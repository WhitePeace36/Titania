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

#define DPLAY_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "util/url_pct.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/poll_eintr.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "util/com_publish.h"

#include <unordered_set>
#include <algorithm>
#include <memory>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <fcntl.h>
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
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {
using tt::StackGuid;
}

extern WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
extern HRESULT tt_p123_create_dp8_threadpool(const GUID &iid, void **out);

namespace tt_dplay {

/* ================================================================== GUIDs */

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
static const GUID DPAID_INet_            = { 0xc4a54da0, 0xe0af, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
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
constexpr HRESULT DVERR_INVALIDFLAGS_      = make_hr(1, 0x015, 0x0078);
constexpr HRESULT DVERR_NOTINITIALIZED_    = make_hr(1, 0x015, 0x0169);
constexpr HRESULT DVERR_NOTRANSPORT_       = make_hr(1, 0x015, 0x0188);

constexpr DWORD DPNA_DATATYPE_STRING_      = 1;
constexpr DWORD DPNA_DATATYPE_DWORD_       = 2;
constexpr DWORD DPNA_DATATYPE_GUID_        = 3;
constexpr DWORD DPNA_DATATYPE_BINARY_      = 4;
constexpr DWORD DPNA_DATATYPE_STRING_ANSI_ = 5;

/* ================================================================== string & GUID helpers */

static std::string to_lower_ascii(const std::string &s) { return tt_ascii_lower_str(s); }

static bool read_safe_wstr(const WCHAR *ws, size_t max_chars, std::string &out)
{
    std::u16string u16;
    if (!tt_read_guest_wstr(ws, u16, max_chars)) return false;
    out = tt_u16_to_utf8(u16);
    return true;
}

static bool read_safe_astr(const char *s, size_t max_chars, std::string &out)
{
    return tt_read_guest_astr(s, out, max_chars);
}

static std::vector<WCHAR> utf8_to_wvec(const std::string &s)
{
    std::u16string u16 = tt_utf8_to_u16(s);
    std::vector<WCHAR> out(u16.size() + 1);
    if (!u16.empty()) memcpy(out.data(), u16.data(), u16.size() * sizeof(WCHAR));
    out[u16.size()] = 0;
    return out;
}

static std::string url_escape(const std::string &s)
{
    return tt_pct_encode_pred(s, [](char ch) {
        unsigned char c = static_cast<unsigned char>(ch);
        bool alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        return !(alnum || c == '-' || c == '_' || c == '.' || c == ':');
    });
}

static std::string url_unescape(const std::string &s)
{
    return tt_pct_decode_units(s);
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
    pthread_mutex_t         mtx = PTHREAD_MUTEX_INITIALIZER;
    std::vector<DP8AddrComp> comps;
    std::vector<BYTE>  user_data;
    ~DP8AddressObj();
};

static pthread_mutex_t g_dp8addr_live_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<const void *> g_dp8addr_live;

static bool dp8addr_publish(DP8AddressObj *o)
{
    tt::SysvScopedLock l(g_dp8addr_live_mtx);
    if (!tt::try_hash_insert_probe(g_dp8addr_live)) return false;
    g_dp8addr_live.insert(static_cast<const void *>(o));
    return true;
}

static void dp8addr_unpublish(DP8AddressObj *o)
{
    tt::SysvScopedLock l(g_dp8addr_live_mtx);
    g_dp8addr_live.erase(static_cast<const void *>(o));
}

DP8AddressObj::~DP8AddressObj()
{
    dp8addr_unpublish(this);
    pthread_mutex_destroy(&mtx);
}

static ULONG WINAPI dp8addr_Release(DP8AddressObj *self);

struct DP8AddrRef {
    DP8AddressObj *p = nullptr;
    explicit DP8AddrRef(DP8AddressObj *o = nullptr) : p(o) {}
    ~DP8AddrRef() { if (p) dp8addr_Release(p); }
    DP8AddrRef(const DP8AddrRef &) = delete;
    DP8AddrRef &operator=(const DP8AddrRef &) = delete;
    DP8AddressObj *operator->() const { return p; }
    DP8AddressObj *get() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};

static bool dp8addr_try_addref(DP8AddressObj *o)
{
    LONG cur = o->ref.load(std::memory_order_acquire);
    while (cur > 0) {
        if (o->ref.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire))
            return true;
    }
    return false;
}

static DP8AddrRef dp8addr_acquire(const void *p)
{
    if (!p) return DP8AddrRef(nullptr);
    tt::SysvScopedLock l(g_dp8addr_live_mtx);
    auto it = g_dp8addr_live.find(p);
    if (it == g_dp8addr_live.end()) return DP8AddrRef(nullptr);
    DP8AddressObj *o = static_cast<DP8AddressObj *>(const_cast<void *>(*it));
    return dp8addr_try_addref(o) ? DP8AddrRef(o) : DP8AddrRef(nullptr);
}

static DP8AddressObj *dp8addr_create_obj();

static DP8AddressObj *dp8addr_from_ip(void *ip_iface)
{
    return ((DP8AddrIpSub *)ip_iface)->parent;
}

static int dp8addr_find_locked(const DP8AddressObj *o, const std::string &name)
{
    for (size_t i = 0; i < o->comps.size(); i++)
        if (strcasecmp(o->comps[i].name.c_str(), name.c_str()) == 0) return (int)i;
    return -1;
}

static HRESULT dp8addr_prep_comp(std::vector<BYTE> &buf, DWORD &type)
{
    size_t sz = buf.size();
    if (sz == 0 || sz > (size_t)UINT32_MAX) return E_INVALIDARG;
    if (type == DPNA_DATATYPE_STRING_) {
        /* exactly one NUL-terminated string (Windows: DPNERR_INVALIDPARAM otherwise, nothing changes) */
        if ((sz & 1u) != 0 || sz < 2) return E_INVALIDARG;
        const WCHAR *w = (const WCHAR *)buf.data();
        size_t n = 0;
        while (n < sz / 2 && w[n]) n++;
        if ((n + 1) * 2 != sz) return E_INVALIDARG;
    } else if (type == DPNA_DATATYPE_STRING_ANSI_) {
        size_t n = strnlen((const char *)buf.data(), sz);
        if (n + 1 != sz) return E_INVALIDARG;
        std::u16string u16;
        if (!tt_acp_to_u16((const char *)buf.data(), n, u16)) return E_OUTOFMEMORY;
        size_t bytes = 0;
        if (u16.size() == SIZE_MAX || !tt::checked_mul(u16.size() + 1u, sizeof(WCHAR), &bytes) || bytes > (size_t)UINT32_MAX)
            return E_OUTOFMEMORY;
        buf.clear();
        buf.shrink_to_fit();
        if (!tt::try_vec_grow(buf, bytes)) return E_OUTOFMEMORY;
        buf.resize(bytes);
        if (!u16.empty()) memcpy(buf.data(), u16.data(), u16.size() * sizeof(WCHAR));
        memset(buf.data() + u16.size() * sizeof(WCHAR), 0, sizeof(WCHAR));
        type = DPNA_DATATYPE_STRING_;
    } else if (type == DPNA_DATATYPE_DWORD_) {
        if (sz != sizeof(DWORD)) return E_INVALIDARG;
    } else if (type == DPNA_DATATYPE_GUID_) {
        if (sz != sizeof(GUID)) return E_INVALIDARG;
    } else if (type == DPNA_DATATYPE_BINARY_) {
        /* raw bytes moved directly */
    } else {
        return E_INVALIDARG;
    }
    return DPN_OK_;
}

static HRESULT dp8addr_store_comp_locked(DP8AddressObj *o, const std::string &name, std::vector<BYTE> &&buf, DWORD type)
{
    int idx = dp8addr_find_locked(o, name);
    if (idx >= 0) {
        o->comps[(size_t)idx].type = type;
        o->comps[(size_t)idx].data = std::move(buf);
    } else {
        std::string ncopy;
        if (!tt::try_str_reserve(ncopy, name.size())) return E_OUTOFMEMORY;
        ncopy.assign(name.data(), name.size());
        if (!tt::try_vec_grow(o->comps, o->comps.size() + 1u)) return E_OUTOFMEMORY;
        o->comps.push_back({ std::move(ncopy), type, std::move(buf) });
    }
    return DPN_OK_;
}

static HRESULT dp8addr_add_comp_locked(DP8AddressObj *o, const std::string &name, const void *data, DWORD sz, DWORD type)
{
    if (name.empty() || !data || sz == 0) return E_INVALIDARG;
    std::vector<BYTE> buf;
    if (!tt::try_vec_grow(buf, sz)) return E_OUTOFMEMORY;
    buf.resize(sz);
    memcpy(buf.data(), data, sz);
    HRESULT hr = dp8addr_prep_comp(buf, type);
    if (hr < 0) return hr;
    return dp8addr_store_comp_locked(o, name, std::move(buf), type);
}

template <typename M>
static inline bool dp_map_can_insert(const M &) noexcept
{
    return tt::try_alloc_probe(sizeof(typename M::value_type) + sizeof(void *) * 4u + 64u);
}

static bool dp_try_copy_comps(std::vector<DP8AddrComp> &dst, const std::vector<DP8AddrComp> &src) noexcept
{
    dst.clear();
    if (src.empty()) return true;
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const auto &c : src) {
        DP8AddrComp out;
        out.type = c.type;
        if (!tt::try_str_reserve(out.name, c.name.size()) ||
            !tt::try_vec_grow(out.data, c.data.size()))
            return false;
        out.name = c.name;
        out.data.assign(c.data.begin(), c.data.end());
        dst.push_back(std::move(out));
    }
    return true;
}

static std::string dp8addr_build_url_from_snap(const std::vector<DP8AddrComp> &comps, const std::vector<BYTE> &user_data)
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
            url += url_escape(tt_guid_format_a(g, true, true));
        } else if (c.type == DPNA_DATATYPE_STRING_ && c.data.size() >= 2) {
            size_t wc = c.data.size() / 2;
            const WCHAR *wp = (const WCHAR *)c.data.data();
            size_t n = 0;
            while (n < wc && wp[n]) n++;
            url += url_escape(tt_u16_to_utf8(wp, n));
        } else {
            std::string raw((const char *)c.data.data(), c.data.size());
            url += url_escape(raw);
        }
    };
    /* Provider first, per Windows DirectPlay8 URL ordering */
    int sp = -1;
    for (size_t i = 0; i < comps.size(); i++) {
        if (comps[i].name == "provider") { sp = (int)i; break; }
    }
    if (sp >= 0) emit_comp(comps[(size_t)sp]);
    for (size_t i = 0; i < comps.size(); i++) {
        if ((int)i == sp) continue;
        emit_comp(comps[i]);
    }
    if (!user_data.empty()) {
        url.push_back('#');
        std::string raw((const char *)user_data.data(), user_data.size());
        url += url_escape(raw);
    }
    return url;
}

static bool dp8addr_snapshot_url(DP8AddressObj *o, std::string &out)
{
    std::vector<DP8AddrComp> comps;
    std::vector<BYTE> ud;
    {
        tt::SysvScopedLock l(o->mtx);
        if (!dp_try_copy_comps(comps, o->comps) ||
            !tt::try_vec_grow(ud, o->user_data.size()))
            return false;
        ud.assign(o->user_data.begin(), o->user_data.end());
    }
    out = dp8addr_build_url_from_snap(comps, ud);
    return true;
}

static HRESULT dp8addr_parse_url_unlocked(DP8AddressObj *o, const std::string &url)
{
    constexpr const char *HDR = "x-directplay:/";
    if (url.size() < 14 || strncasecmp(url.c_str(), HDR, 14) != 0)
        return DPNERR_INVALIDURL_;
    DP8AddressObj tmp{};
    std::string body = url.substr(14);
    size_t hash = body.find('#');
    if (hash != std::string::npos) {
        std::string ud = url_unescape(body.substr(hash + 1));
        if (!tt::try_vec_grow(tmp.user_data, ud.size())) return E_OUTOFMEMORY;
        tmp.user_data.assign(ud.begin(), ud.end());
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
            if (tt_guid_parse_a(val.data(), val.size(), &g, TT_GUID_BRACES_OPT)) {
                HRESULT hr = dp8addr_add_comp_locked(&tmp, key, &g, sizeof(GUID), DPNA_DATATYPE_GUID_);
                if (hr < 0) return hr;
                continue;
            }
        }
        if (key == "port" || key == "baud" || key == "traversalmode") {
            char *endp = nullptr;
            unsigned long v = strtoul(val.c_str(), &endp, 10);
            if (endp && *endp == 0 && !val.empty()) {
                DWORD dw = (DWORD)v;
                HRESULT hr = dp8addr_add_comp_locked(&tmp, key, &dw, sizeof(DWORD), DPNA_DATATYPE_DWORD_);
                if (hr < 0) return hr;
                continue;
            }
        }
        auto wv = utf8_to_wvec(val);
        HRESULT hr = dp8addr_add_comp_locked(&tmp, key, wv.data(), (DWORD)(wv.size() * sizeof(WCHAR)), DPNA_DATATYPE_STRING_);
        if (hr < 0) return hr;
    }
    tt::SysvScopedLock l(o->mtx);
    o->comps.swap(tmp.comps);
    o->user_data.swap(tmp.user_data);
    return DPN_OK_;
}

static HRESULT WINAPI TT_NOSP dp8addr_QI(DP8AddressObj *self, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    if (tt_guid_eq(iid, IID_IUnknown_) || tt_guid_eq(iid, IID_IDirectPlay8Address_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        if (!tt::com_poke_ptr_ms(ppv, self)) { dp8addr_Release(self); return E_POINTER; }
        return S_OK;
    }
    if (tt_guid_eq(iid, IID_IDirectPlay8AddressIP_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        if (!tt::com_poke_ptr_ms(ppv, &self->iface_ip)) { dp8addr_Release(self); return E_POINTER; }
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dp8addr_AddRef(DP8AddressObj *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dp8addr_Release(DP8AddressObj *self)
{
    LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) {
        dp8addr_unpublish(self);
        delete self;
    }
    return (ULONG)r;
}
static HRESULT WINAPI dp8addr_BuildFromURLW(DP8AddressObj *self, WCHAR *url)
{
    std::string u;
    if (!read_safe_wstr(url, 8192, u)) return E_POINTER;
    return dp8addr_parse_url_unlocked(self, u);
}
static HRESULT WINAPI dp8addr_BuildFromURLA(DP8AddressObj *self, char *url)
{
    std::string u;
    if (!read_safe_astr(url, 8192, u)) return E_POINTER;
    u = tt_u16_to_utf8(tt_acp_to_u16(u));
    return dp8addr_parse_url_unlocked(self, u);
}
static HRESULT WINAPI dp8addr_Duplicate(DP8AddressObj *self, void **ppNew)
{
    if (!ppNew || !tt::com_clear(ppNew)) return E_POINTER;
    DP8AddressObj *dup = dp8addr_create_obj();
    if (!dup) return E_OUTOFMEMORY;
    bool ok = false;
    {
        tt::SysvScopedLock l(self->mtx);
        if (dp_try_copy_comps(dup->comps, self->comps) &&
            tt::try_vec_grow(dup->user_data, self->user_data.size())) {
            dup->user_data.assign(self->user_data.begin(), self->user_data.end());
            ok = true;
        }
    }
    if (!ok) {
        dp8addr_Release(dup);
        return E_OUTOFMEMORY;
    }
    if (!tt::com_poke_ptr_ms(ppNew, dup)) {
        dp8addr_Release(dup);
        return E_POINTER;
    }
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_SetEqual(DP8AddressObj *self, DP8AddressObj *other)
{
    if (!other) return E_POINTER;
    if (other == self) return DPN_OK_;
    DP8AddrRef oref = dp8addr_acquire(other);
    if (!oref) return E_INVALIDARG;
    std::vector<DP8AddrComp> c;
    std::vector<BYTE> ud;
    {
        tt::SysvScopedLock l(oref->mtx);
        if (!dp_try_copy_comps(c, oref->comps) ||
            !tt::try_vec_grow(ud, oref->user_data.size()))
            return E_OUTOFMEMORY;
        ud.assign(oref->user_data.begin(), oref->user_data.end());
    }
    {
        tt::SysvScopedLock l(self->mtx);
        self->comps = std::move(c);
        self->user_data = std::move(ud);
    }
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_IsEqual(DP8AddressObj *self, DP8AddressObj *other)
{
    if (!other) return E_POINTER;
    if (other == self) return DPNSUCCESS_EQUAL_;
    DP8AddrRef oref = dp8addr_acquire(other);
    if (!oref) return E_INVALIDARG;
    std::string u1, u2;
    if (!dp8addr_snapshot_url(self, u1) || !dp8addr_snapshot_url(oref.get(), u2))
        return E_OUTOFMEMORY;
    return (u1 == u2) ? DPNSUCCESS_EQUAL_ : DPNSUCCESS_NOTEQUAL_;
}
static HRESULT WINAPI dp8addr_Clear(DP8AddressObj *self)
{
    tt::SysvScopedLock l(self->mtx);
    self->comps.clear();
    self->user_data.clear();
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetURLW(DP8AddressObj *self, WCHAR *buf, DWORD *pNumChars)
{
    DWORD have = 0;
    if (!pNumChars || !tt_probe_peek_copy(&have, pNumChars, sizeof have) || !tt_probe_poke_copy(pNumChars, &have, sizeof have))
        return E_POINTER;
    if (!buf && have) return E_POINTER;
    std::string url;
    if (!dp8addr_snapshot_url(self, url)) return E_OUTOFMEMORY;
    auto wv = utf8_to_wvec(url);
    DWORD need = (DWORD)wv.size();
    if (!tt_probe_poke_copy(pNumChars, &need, sizeof need)) return E_POINTER;
    if (!buf || have < need) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_probe_poke_copy(buf, wv.data(), (size_t)need * sizeof(WCHAR))) return E_POINTER;
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetURLA(DP8AddressObj *self, char *buf, DWORD *pNumChars)
{
    DWORD have = 0;
    if (!pNumChars || !tt_probe_peek_copy(&have, pNumChars, sizeof have) || !tt_probe_poke_copy(pNumChars, &have, sizeof have))
        return E_POINTER;
    if (!buf && have) return E_POINTER;
    std::string url;
    if (!dp8addr_snapshot_url(self, url)) return E_OUTOFMEMORY;
    url = tt_u16_to_acp(tt_utf8_to_u16(url));
    DWORD need = (DWORD)url.size() + 1u;
    if (!tt_probe_poke_copy(pNumChars, &need, sizeof need)) return E_POINTER;
    if (!buf || have < need) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_probe_poke_copy(buf, url.c_str(), need)) return E_POINTER;
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetSP(DP8AddressObj *self, GUID *pguid)
{
    if (!pguid || !tt_mem_writable(pguid, sizeof(GUID))) return E_POINTER;
    GUID g{};
    {
        tt::SysvScopedLock l(self->mtx);
        int idx = dp8addr_find_locked(self, "provider");
        if (idx < 0 || self->comps[(size_t)idx].data.size() != sizeof(GUID)) return DPNERR_DOESNOTEXIST_;
        memcpy(&g, self->comps[(size_t)idx].data.data(), sizeof(GUID));
    }
    return tt_probe_poke_copy(pguid, &g, sizeof(GUID)) ? DPN_OK_ : E_POINTER;
}
static HRESULT WINAPI dp8addr_GetUserData(DP8AddressObj *self, void *buf, DWORD *pSize)
{
    DWORD have = 0;
    if (!pSize || !tt_probe_peek_copy(&have, pSize, sizeof(DWORD)) || !tt_mem_writable(pSize, sizeof(DWORD)))
        return E_POINTER;
    std::vector<BYTE> ud;
    {
        tt::SysvScopedLock l(self->mtx);
        if (!self->user_data.empty()) {
            if (!tt::try_vec_grow(ud, self->user_data.size())) return E_OUTOFMEMORY;
            ud.assign(self->user_data.begin(), self->user_data.end());
        }
    }
    if (ud.empty()) {
        return tt::com_poke_u32_ms(pSize, 0u) ? DPNERR_DOESNOTEXIST_ : E_POINTER;
    }
    DWORD need = (DWORD)ud.size();
    if (!tt::com_poke_u32_ms(pSize, need)) return E_POINTER;
    if (!buf || have < need) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_probe_poke_copy(buf, ud.data(), need)) return E_POINTER;
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_SetSP(DP8AddressObj *self, const GUID *pguid)
{
    GUID g{};
    if (!tt_probe_read_guid(pguid, &g)) return E_POINTER;
    tt::SysvScopedLock l(self->mtx);
    return dp8addr_add_comp_locked(self, "provider", &g, sizeof(GUID), DPNA_DATATYPE_GUID_);
}
/* Copy guest bytes without arbitrary caps, guarding OOM and concurrent unmap */
static HRESULT dp_copy_guest_bytes(const void *src, size_t sz, std::vector<BYTE> &dst, HRESULT bad_ptr_hr = E_POINTER)
{
    dst.clear();
    if (sz == 0) return S_OK;
    if (!src || !tt_mem_readable(src, sz)) return bad_ptr_hr;
    if (!tt::try_vec_grow(dst, sz)) return E_OUTOFMEMORY;
    dst.resize(sz);
    if (!tt_peek_copy(dst.data(), src, sz)) { dst.clear(); return bad_ptr_hr; }
    return S_OK;
}
static HRESULT WINAPI dp8addr_SetUserData(DP8AddressObj *self, const void *data, DWORD sz)
{
    std::vector<BYTE> copy;
    HRESULT hr = dp_copy_guest_bytes(data, sz, copy, E_POINTER);
    if (hr < 0) return hr;
    tt::SysvScopedLock l(self->mtx);
    self->user_data = std::move(copy);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetNumComponents(DP8AddressObj *self, DWORD *pn)
{
    if (!pn || !tt_mem_writable(pn, sizeof(DWORD))) return E_POINTER;
    DWORD n;
    { tt::ScopedLock l(self->mtx); n = (DWORD)self->comps.size(); }
    return tt::com_poke_u32_ms(pn, n) ? DPN_OK_ : E_POINTER;
}
static HRESULT WINAPI dp8addr_GetComponentByName(DP8AddressObj *self, const WCHAR *wname, void *buf, DWORD *pSize, DWORD *pType)
{
    DWORD have = 0;
    if (!pSize || !pType || !tt_mem_writable(pSize, sizeof(DWORD)) || !tt_mem_writable(pType, sizeof(DWORD)) ||
        !tt_probe_peek_copy(&have, pSize, sizeof(DWORD)))
        return E_POINTER;
    if (!buf && have) return E_POINTER;
    std::string name;
    if (!read_safe_wstr(wname, 256, name)) return E_POINTER;
    DP8AddrComp c;
    {
        tt::SysvScopedLock l(self->mtx);
        int idx = dp8addr_find_locked(self, name);
        if (idx < 0) return DPNERR_DOESNOTEXIST_;
        const auto &src = self->comps[(size_t)idx];
        c.type = src.type;
        if (!src.data.empty()) {
            if (!tt::try_vec_grow(c.data, src.data.size())) return E_OUTOFMEMORY;
            c.data.assign(src.data.begin(), src.data.end());
        }
    }
    DWORD need = (DWORD)c.data.size();
    if (!tt::com_poke_u32_ms(pType, c.type) || !tt::com_poke_u32_ms(pSize, need)) return E_POINTER;
    if (!buf || have < need) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_probe_poke_copy(buf, c.data.data(), need)) return E_POINTER;
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetComponentByIndex(DP8AddressObj *self, DWORD idx, WCHAR *wname, DWORD *pNameLen,
                                                  void *buf, DWORD *pBufSz, DWORD *pType)
{
    DWORD have_name = 0, have_buf = 0;
    if (!pNameLen || !pBufSz || !pType ||
        !tt_mem_writable(pNameLen, sizeof(DWORD)) || !tt_mem_writable(pBufSz, sizeof(DWORD)) ||
        !tt_mem_writable(pType, sizeof(DWORD)) ||
        !tt_probe_peek_copy(&have_name, pNameLen, sizeof(DWORD)) ||
        !tt_probe_peek_copy(&have_buf, pBufSz, sizeof(DWORD)))
        return E_POINTER;
    if ((!wname && have_name) || (!buf && have_buf)) return E_POINTER;
    DP8AddrComp c;
    {
        tt::SysvScopedLock l(self->mtx);
        if (idx >= self->comps.size()) return DPNERR_DOESNOTEXIST_;
        const auto &src = self->comps[idx];
        if (!tt::try_str_reserve(c.name, src.name.size())) return E_OUTOFMEMORY;
        if (!src.data.empty() && !tt::try_vec_grow(c.data, src.data.size())) return E_OUTOFMEMORY;
        c.name.assign(src.name.data(), src.name.size());
        c.type = src.type;
        if (!src.data.empty()) c.data.assign(src.data.begin(), src.data.end());
    }
    auto wv = utf8_to_wvec(c.name);
    DWORD need_name = (DWORD)wv.size();
    DWORD need_buf  = (DWORD)c.data.size();
    if (!tt::com_poke_u32_ms(pNameLen, need_name) ||
        !tt::com_poke_u32_ms(pBufSz, need_buf) ||
        !tt::com_poke_u32_ms(pType, c.type))
        return E_POINTER;
    if (!wname || !buf || have_name < need_name || have_buf < need_buf) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(wname, (size_t)need_name * sizeof(WCHAR)) || !tt_mem_writable(buf, need_buf))
        return E_POINTER;
    if (!tt_probe_poke_copy(wname, wv.data(), (size_t)need_name * sizeof(WCHAR)) ||
        !tt_probe_poke_copy(buf, c.data.data(), need_buf))
        return E_POINTER;
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_AddComponent(DP8AddressObj *self, const WCHAR *wname, const void *data, DWORD sz, DWORD type)
{
    std::string name;
    if (!read_safe_wstr(wname, 256, name)) return E_POINTER;
    if (name.empty() || !data || sz == 0) return E_INVALIDARG;
    std::vector<BYTE> copy;
    HRESULT hr = dp_copy_guest_bytes(data, sz, copy, E_INVALIDARG);
    if (hr < 0) return hr;
    hr = dp8addr_prep_comp(copy, type);
    if (hr < 0) return hr;
    tt::SysvScopedLock l(self->mtx);
    return dp8addr_store_comp_locked(self, name, std::move(copy), type);
}
static HRESULT WINAPI dp8addr_GetDevice(DP8AddressObj *self, GUID *pguid)
{
    if (!pguid || !tt_mem_writable(pguid, sizeof(GUID))) return E_POINTER;
    GUID g{};
    {
        tt::SysvScopedLock l(self->mtx);
        int idx = dp8addr_find_locked(self, "device");
        if (idx < 0 || self->comps[(size_t)idx].data.size() != sizeof(GUID)) return DPNERR_DOESNOTEXIST_;
        memcpy(&g, self->comps[(size_t)idx].data.data(), sizeof(GUID));
    }
    return tt_probe_poke_copy(pguid, &g, sizeof(GUID)) ? DPN_OK_ : E_POINTER;
}
static HRESULT WINAPI dp8addr_SetDevice(DP8AddressObj *self, const GUID *pguid)
{
    GUID g{};
    if (!tt_probe_read_guid(pguid, &g)) return E_POINTER;
    tt::SysvScopedLock l(self->mtx);
    return dp8addr_add_comp_locked(self, "device", &g, sizeof(GUID), DPNA_DATATYPE_GUID_);
}
static HRESULT WINAPI dp8addr_BuildFromDP4(DP8AddressObj *self, void *pvAddr, DWORD sz)
{
    if (!pvAddr || sz == 0 || !tt_mem_readable(pvAddr, sz)) return E_INVALIDARG;
    tt::SysvScopedLock l(self->mtx);
    self->comps.clear();
    dp8addr_add_comp_locked(self, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
    return DPN_OK_;
}

/* IDirectPlay8AddressIP methods */
static HRESULT WINAPI TT_NOSP dp8addrip_QI(void *iface, const GUID *riid, void **ppv) { return dp8addr_QI(dp8addr_from_ip(iface), riid, ppv); }
static ULONG WINAPI dp8addrip_AddRef(void *iface) { return dp8addr_AddRef(dp8addr_from_ip(iface)); }
static ULONG WINAPI dp8addrip_Release(void *iface) { return dp8addr_Release(dp8addr_from_ip(iface)); }
static HRESULT WINAPI dp8addrip_BuildFromSockAddr(void *iface, const void *sa)
{
    uint8_t b[16] = {};
    if (!sa || !tt_probe_peek_copy(b, sa, sizeof(b))) return E_POINTER;
    auto *o = dp8addr_from_ip(iface);
    uint16_t family = (uint16_t)(b[0] | (b[1] << 8));
    if (family != 2 /* AF_INET */) return E_INVALIDARG;
    DWORD port = ((DWORD)b[2] << 8) | (DWORD)b[3];
    char ip[32];
    snprintf(ip, sizeof ip, "%u.%u.%u.%u", b[4], b[5], b[6], b[7]);
    auto wv = utf8_to_wvec(ip);
    tt::SysvScopedLock l(o->mtx);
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
    tt::SysvScopedLock l(o->mtx);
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
    GUID dev{};
    bool has_dev = pAdapter && tt_probe_read_guid(pAdapter, &dev);
    tt::SysvScopedLock l(o->mtx);
    o->comps.clear();
    dp8addr_add_comp_locked(o, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
    if (has_dev) dp8addr_add_comp_locked(o, "device", &dev, sizeof(GUID), DPNA_DATATYPE_GUID_);
    if (port) dp8addr_add_comp_locked(o, "port", &port, sizeof(DWORD), DPNA_DATATYPE_DWORD_);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addrip_GetSockAddress(void *iface, void *sa, DWORD *pSize)
{
    DWORD have = 0;
    if (!pSize || !tt_mem_writable(pSize, sizeof(DWORD)) || !tt_probe_peek_copy(&have, pSize, sizeof(DWORD)))
        return E_POINTER;
    if (!tt::com_poke_u32_ms(pSize, 16u)) return E_POINTER;
    if (!sa || have < 16) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(sa, 16)) return E_POINTER;
    auto *o = dp8addr_from_ip(iface);
    uint8_t out[16] = {};
    out[0] = 2; out[1] = 0; /* AF_INET */
    out[4] = 127; out[5] = 0; out[6] = 0; out[7] = 1;
    {
        tt::SysvScopedLock l(o->mtx);
        int pi = dp8addr_find_locked(o, "port");
        if (pi >= 0 && o->comps[(size_t)pi].data.size() == 4) {
            DWORD p = 0; memcpy(&p, o->comps[(size_t)pi].data.data(), 4);
            out[2] = (uint8_t)((p >> 8) & 0xFF); out[3] = (uint8_t)(p & 0xFF);
        }
        int hi = dp8addr_find_locked(o, "hostname");
        if (hi >= 0 && o->comps[(size_t)hi].data.size() >= 2) {
            char h[64];
            size_t hlen = 0;
            const WCHAR *wp = (const WCHAR *)o->comps[(size_t)hi].data.data();
            size_t wcnt = o->comps[(size_t)hi].data.size() / 2;
            for (size_t i = 0; i < wcnt && wp[i] && hlen + 1 < sizeof(h); i++)
                h[hlen++] = (char)wp[i];
            h[hlen] = 0;
            unsigned a = 0, b = 0, c = 0, d = 0;
            if (sscanf(h, "%u.%u.%u.%u", &a, &b, &c, &d) == 4 && a < 256 && b < 256 && c < 256 && d < 256) {
                out[4] = (uint8_t)a; out[5] = (uint8_t)b; out[6] = (uint8_t)c; out[7] = (uint8_t)d;
            }
        }
    }
    return tt_probe_poke_copy(sa, out, 16) ? DPN_OK_ : E_POINTER;
}
static HRESULT WINAPI dp8addrip_GetLocalAddress(void *iface, GUID *pAdapter, WORD *pPort)
{
    auto *o = dp8addr_from_ip(iface);
    GUID dev{};
    DWORD p = 0;
    {
        tt::SysvScopedLock l(o->mtx);
        int di = dp8addr_find_locked(o, "device");
        if (di >= 0 && o->comps[(size_t)di].data.size() == sizeof(GUID))
            memcpy(&dev, o->comps[(size_t)di].data.data(), sizeof(GUID));
        int pi = dp8addr_find_locked(o, "port");
        if (pi >= 0 && o->comps[(size_t)pi].data.size() == 4) memcpy(&p, o->comps[(size_t)pi].data.data(), 4);
    }
    if (pAdapter && tt_mem_writable(pAdapter, sizeof(GUID))) (void)tt_probe_poke_copy(pAdapter, &dev, sizeof(GUID));
    WORD wp = (WORD)p;
    if (pPort && tt_mem_writable(pPort, sizeof(WORD))) (void)tt_probe_poke_copy(pPort, &wp, sizeof(WORD));
    return DPN_OK_;
}
static HRESULT WINAPI dp8addrip_GetAddress(void *iface, WCHAR *wszAddr, DWORD *pLen, WORD *pPort)
{
    DWORD have = 0;
    if (!pLen || !tt_mem_writable(pLen, sizeof(DWORD)) || !tt_probe_peek_copy(&have, pLen, sizeof(DWORD)))
        return E_POINTER;
    auto *o = dp8addr_from_ip(iface);
    std::vector<BYTE> hdata;
    DWORD p = 0;
    {
        tt::SysvScopedLock l(o->mtx);
        int hi = dp8addr_find_locked(o, "hostname");
        if (hi < 0) return DPNERR_DOESNOTEXIST_;
        hdata = o->comps[(size_t)hi].data;
        int pi = dp8addr_find_locked(o, "port");
        if (pi >= 0 && o->comps[(size_t)pi].data.size() == 4) memcpy(&p, o->comps[(size_t)pi].data.data(), 4);
    }
    DWORD need = (DWORD)(hdata.size() / sizeof(WCHAR));
    if (!tt::com_poke_u32_ms(pLen, need)) return E_POINTER;
    WORD wp = (WORD)p;
    if (pPort && tt_mem_writable(pPort, sizeof(WORD))) (void)tt_probe_poke_copy(pPort, &wp, sizeof(WORD));
    if (!wszAddr || have < need) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_probe_poke_copy(wszAddr, hdata.data(), (size_t)need * sizeof(WCHAR))) return E_POINTER;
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

static DP8AddressObj *dp8addr_create_obj()
{
    auto *o = new (std::nothrow) DP8AddressObj();
    if (!o) return nullptr;
    o->vtbl = k_dp8addr_vtbl;
    o->iface_ip = { k_dp8addrip_vtbl, o };
    if (!dp8addr_publish(o)) { delete o; return nullptr; }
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
        if (!tt_probe_peek_copy(&sz, app, sizeof(DWORD))) return out;
        if (sz < sizeof(DPN_APPLICATION_DESC_) || sz > 4096 || !tt_mem_readable(app, sizeof(DPN_APPLICATION_DESC_)))
            return out;
        if (!tt_probe_peek_copy(&out.desc, app, sizeof(DPN_APPLICATION_DESC_))) return out;
        out.desc.dwSize = sizeof(DPN_APPLICATION_DESC_);
        auto copy_wstr = [](const WCHAR *ws, std::vector<WCHAR> &dst) {
            if (!ws) return;
            std::u16string tmp;
            if (!tt_peek_guest_wstr(ws, tmp)) return;
            if (!tt::try_vec_grow(dst, tmp.size() + 1u)) return;
            dst.resize(tmp.size() + 1u);
            if (!tmp.empty()) memcpy(dst.data(), tmp.data(), tmp.size() * sizeof(WCHAR));
            dst[tmp.size()] = 0;
        };
        auto copy_blob = [](const void *src, DWORD n, std::vector<BYTE> &dst, DWORD &out_n) {
            out_n = 0;
            if (!src || n == 0) return;
            if (dp_copy_guest_bytes(src, n, dst, E_POINTER) >= 0) out_n = n;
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
    std::map<DWORD, DP8NetObj *> peers;
};
static pthread_mutex_t g_dp8_hosts_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::vector<DP8HostEntry> g_dp8_hosts;

struct DP8NetObj {
    const void *const *vtbl;
    std::atomic<LONG>  ref{ 1 };
    DP8Role            role = DP8Role::Peer;
    pthread_mutex_t         mtx = PTHREAD_MUTEX_INITIALIZER;
    bool               initialized = false;
    bool               hosting = false;
    bool               connected = false;
    DP8NetObj         *session_host = nullptr;
    DWORD              local_dpnid = 0;
    std::atomic<DWORD> next_dpnid{ 2 };
    void              *user_ctx = nullptr;
    void              *msg_handler = nullptr;
    DPN_CAPS_          caps = { sizeof(DPN_CAPS_), 0, 200, 14, 15000 };
    DPN_SP_CAPS_       sp_caps = { sizeof(DPN_SP_CAPS_), 0x0F, 3, 5, 1500, 1500, 983, 1, 0x10000 };
    std::vector<BYTE>  app_desc;
    std::map<DWORD, std::vector<BYTE>> groups;
    std::map<DWORD, void *> async_ops;
    std::map<DWORD, void *> pending_bufs;
    DWORD              next_id = 2;
    ~DP8NetObj();
};

static bool dp8net_try_addref(DP8NetObj *obj)
{
    if (!obj) return false;
    LONG cur = obj->ref.load(std::memory_order_relaxed);
    while (cur > 0) {
        if (obj->ref.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_relaxed))
            return true;
    }
    return false;
}

static void dp8_host_unregister_locked(DP8NetObj *obj)
{
    obj->session_host = nullptr;
    size_t out = 0;
    for (size_t i = 0; i < g_dp8_hosts.size(); i++) {
        if (g_dp8_hosts[i].owner == obj) {
            for (auto &kv : g_dp8_hosts[i].peers) {
                if (kv.second && kv.second != obj) kv.second->session_host = nullptr;
            }
            continue;
        }
        for (auto it = g_dp8_hosts[i].peers.begin(); it != g_dp8_hosts[i].peers.end(); ) {
            if (it->second == obj) it = g_dp8_hosts[i].peers.erase(it);
            else ++it;
        }
        if (out != i) {
            g_dp8_hosts[out] = std::move(g_dp8_hosts[i]);
            g_dp8_hosts[out].app_desc.fixup();
        }
        out++;
    }
    g_dp8_hosts.resize(out);
}

static void dp8_host_unregister(DP8NetObj *obj)
{
    tt::SysvScopedLock hl(g_dp8_hosts_mtx);
    dp8_host_unregister_locked(obj);
}

DP8NetObj::~DP8NetObj()
{
    dp8_host_unregister(this);
    for (auto &kv : pending_bufs) if (kv.second) tt_heap_free(kv.second);
}

static DWORD dp8addr_extract_port(const void *addr_iface)
{
    DP8AddrRef o = dp8addr_acquire(addr_iface);
    if (!o) return 0;
    tt::SysvScopedLock l(o->mtx);
    int idx = dp8addr_find_locked(o.get(), "port");
    if (idx >= 0 && o->comps[(size_t)idx].data.size() >= sizeof(DWORD)) {
        DWORD port = 0;
        memcpy(&port, o->comps[(size_t)idx].data.data(), sizeof(DWORD));
        return port;
    }
    return 0;
}

static HRESULT dp8_enum_sp_common(const GUID *pguidSP, DPN_SERVICE_PROVIDER_INFO_ *buf, DWORD *pcb, DWORD *pcRet)
{
    DWORD have = 0;
    if (!pcb || !pcRet || !tt_mem_writable(pcb, sizeof(DWORD)) || !tt_mem_writable(pcRet, sizeof(DWORD)) ||
        !tt_probe_peek_copy(&have, pcb, sizeof(DWORD)))
        return E_POINTER;
    if (pguidSP) {
        GUID spg = {};
        if (!tt_probe_read_guid(pguidSP, &spg)) return E_POINTER;
        if (!tt_guid_eq(spg, CLSID_DP8SP_TCPIP_)) return DPNERR_DOESNOTEXIST_;
    }
    static const char16_t k_name[] = u"DirectPlay8 TCP/IP Service Provider";
    DWORD name_bytes = (DWORD)sizeof(k_name);
    DWORD need = (DWORD)sizeof(DPN_SERVICE_PROVIDER_INFO_) + name_bytes;
    if (!tt::com_poke_u32_ms(pcb, need)) return E_POINTER;
    if (!buf || have < need) {
        return tt::com_poke_u32_ms(pcRet, 0u) ? DPNERR_BUFFERTOOSMALL_ : E_POINTER;
    }
    if (!tt_mem_writable(buf, need)) return E_POINTER;
    WCHAR *str_dst = (WCHAR *)((BYTE *)buf + sizeof(DPN_SERVICE_PROVIDER_INFO_));
    DPN_SERVICE_PROVIDER_INFO_ info = {};
    info.dwFlags = 0;
    info.guid = CLSID_DP8SP_TCPIP_;
    info.pwszName = str_dst;
    if (!tt_probe_poke_copy(str_dst, k_name, name_bytes) ||
        !tt_probe_poke_copy(buf, &info, sizeof(info)) ||
        !tt::com_poke_u32_ms(pcRet, 1u))
        return E_POINTER;
    return DPN_OK_;
}

static ULONG WINAPI dp8net_Release(DP8NetObj *self);
static HRESULT WINAPI TT_NOSP dp8net_QI(DP8NetObj *self, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    const GUID &want = (self->role == DP8Role::Peer) ? IID_IDirectPlay8Peer_
                     : (self->role == DP8Role::Client) ? IID_IDirectPlay8Client_ : IID_IDirectPlay8Server_;
    if (tt_guid_eq(iid, IID_IUnknown_) || tt_guid_eq(iid, want)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        if (!tt::com_poke_ptr_ms(ppv, self)) { dp8net_Release(self); return E_POINTER; }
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
    tt::ScopedLock l(self->mtx);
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
    {
        tt::SysvScopedLock l(self->mtx);
        if (!self->initialized) return DPNERR_UNINITIALIZED_;
    }
    return dp8_enum_sp_common(sp, buf, pcb, pcRet);
}
static HRESULT WINAPI dp8net_Close(DP8NetObj *self, DWORD)
{
    tt::UnwindUndo self_undo(self, [](void *p) { dp8net_Release((DP8NetObj *)p); });
    dp8net_AddRef(self);
    bool was_hosting = false;
    PFNDPNMESSAGEHANDLER_ handler = nullptr;
    void *uctx = nullptr;
    {
        tt::SysvScopedLock l(self->mtx);
        if (!self->initialized) { self_undo.end(); dp8net_Release(self); return DPNERR_UNINITIALIZED_; }
        was_hosting = self->hosting;
        handler = (PFNDPNMESSAGEHANDLER_)self->msg_handler;
        uctx = self->user_ctx;
        self->initialized = false;
        self->hosting = false;
        self->connected = false;
        self->local_dpnid = 0;
        self->groups.clear();
        self->async_ops.clear();
        for (auto &kv : self->pending_bufs) if (kv.second) tt_heap_free(kv.second);
        self->pending_bufs.clear();
        dp8_host_unregister(self);
    }
    if (was_hosting && handler && tt_code_callable((const void *)handler)) {
        DPNMSG_DESTROY_PLAYER_ dp = { sizeof(dp), 1, nullptr, 1 /* DPNDESTROYPLAYERREASON_NORMAL */ };
        tt::AppCall app;
        handler(uctx, 0xFFFF0009u /* DPN_MSGID_DESTROY_PLAYER */, &dp);
    }
    self_undo.end();
    dp8net_Release(self);
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_GetCaps(DP8NetObj *self, DPN_CAPS_ *pcaps, DWORD)
{
    if (!pcaps || !tt_mem_writable(pcaps, sizeof(DPN_CAPS_))) return E_POINTER;
    DPN_CAPS_ in = {};
    if (!tt_peek_copy(&in, pcaps, sizeof(in))) return E_POINTER;
    DPN_CAPS_ out = {};
    {
        tt::SysvScopedLock l(self->mtx);
        if (!self->initialized) return DPNERR_UNINITIALIZED_;
        if (in.dwSize < sizeof(DPN_CAPS_)) return E_INVALIDARG;
        out = self->caps;
    }
    out.dwSize = in.dwSize;
    return tt_poke_copy(pcaps, &out, sizeof(out)) ? DPN_OK_ : E_POINTER;
}
static HRESULT WINAPI dp8net_SetCaps(DP8NetObj *self, const DPN_CAPS_ *pcaps, DWORD)
{
    DPN_CAPS_ in = {};
    if (!pcaps || !tt_probe_peek_copy(&in, pcaps, sizeof(in))) return E_POINTER;
    tt::SysvScopedLock l(self->mtx);
    if (!self->initialized) return DPNERR_UNINITIALIZED_;
    if (in.dwSize < sizeof(DPN_CAPS_)) return E_INVALIDARG;
    self->caps = in;
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_GetSPCaps(DP8NetObj *self, const GUID *sp, DPN_SP_CAPS_ *pcaps, DWORD)
{
    GUID spg = {};
    DPN_SP_CAPS_ caps = {};
    if (!tt_probe_read_guid(sp, &spg) || !pcaps || !tt_mem_writable(pcaps, sizeof(DPN_SP_CAPS_)) ||
        !tt_probe_peek_copy(&caps, pcaps, sizeof(caps)))
        return E_POINTER;
    DPN_SP_CAPS_ out = {};
    {
        tt::SysvScopedLock l(self->mtx);
        if (!self->initialized) return DPNERR_UNINITIALIZED_;
        if (caps.dwSize < sizeof(DPN_SP_CAPS_)) return E_INVALIDARG;
        out = self->sp_caps;
    }
    out.dwSize = caps.dwSize;
    return tt_probe_poke_copy(pcaps, &out, sizeof(out)) ? DPN_OK_ : E_POINTER;
}
static HRESULT WINAPI dp8net_SetSPCaps(DP8NetObj *self, const GUID *sp, const DPN_SP_CAPS_ *caps, DWORD)
{
    GUID spg = {};
    DPN_SP_CAPS_ in = {};
    if (!tt_probe_read_guid(sp, &spg) || !caps || !tt_probe_peek_copy(&in, caps, sizeof(in)))
        return E_POINTER;
    if (in.dwSize < sizeof(DPN_SP_CAPS_) || in.dwNumThreads == 0) return E_INVALIDARG;
    tt::SysvScopedLock l(self->mtx);
    if (!self->initialized) return DPNERR_UNINITIALIZED_;
    self->sp_caps = in;
    self->sp_caps.dwSize = sizeof(DPN_SP_CAPS_);
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_GetLocalHostAddrs(DP8NetObj *self, void **prgpAddr, DWORD *pcAddr, DWORD)
{
    DWORD have = 0;
    if (!pcAddr || !tt_mem_writable(pcAddr, sizeof(DWORD)) || !tt_probe_peek_copy(&have, pcAddr, sizeof(DWORD)))
        return E_POINTER;
    {
        tt::SysvScopedLock l(self->mtx);
        if (!self->initialized) return DPNERR_UNINITIALIZED_;
    }
    if (!tt::com_poke_u32_ms(pcAddr, 1u)) return E_POINTER;
    if (!prgpAddr || have < 1) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(prgpAddr, sizeof(void *))) return E_POINTER;
    DP8AddressObj *addr = dp8addr_create_obj();
    if (!addr) return E_OUTOFMEMORY;
    static const char16_t k_lo[] = u"127.0.0.1";
    dp8addr_add_comp_locked(addr, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
    dp8addr_add_comp_locked(addr, "hostname", k_lo, sizeof(k_lo), DPNA_DATATYPE_STRING_);
    if (!tt::com_poke_ptr_ms(prgpAddr, addr)) {
        dp8addr_Release(addr);
        return E_POINTER;
    }
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_CancelAsync(DP8NetObj *s, DWORD hAsyncHandle, DWORD)
{
    auto *cancelled = new (std::nothrow) std::vector<std::pair<DWORD, void *>>();
    if (!cancelled) return E_OUTOFMEMORY;
    PFNDPNMESSAGEHANDLER_ handler = nullptr;
    void *uctx = nullptr;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) { delete cancelled; return DPNERR_UNINITIALIZED_; }
        handler = (PFNDPNMESSAGEHANDLER_)s->msg_handler;
        uctx = s->user_ctx;
        if (hAsyncHandle != 0) {
            auto it = s->async_ops.find(hAsyncHandle);
            if (it == s->async_ops.end()) { delete cancelled; return (HRESULT)0x80158360; /* DPNERR_INVALIDHANDLE */ }
            if (!tt::try_vec_grow(*cancelled, 1u)) { delete cancelled; return E_OUTOFMEMORY; }
            cancelled->push_back(*it);
            s->async_ops.erase(it);
        } else {
            if (!s->async_ops.empty() && !tt::try_vec_grow(*cancelled, s->async_ops.size())) {
                delete cancelled;
                return E_OUTOFMEMORY;
            }
            for (const auto &kv : s->async_ops) cancelled->push_back(kv);
            s->async_ops.clear();
        }
    }
    tt::UnwindUndo self_undo(s, [](void *p) { dp8net_Release((DP8NetObj *)p); });
    dp8net_AddRef(s);
    tt::UnwindUndo can_undo(cancelled, [](void *p) { delete static_cast<std::vector<std::pair<DWORD, void *>> *>(p); });
    if (handler && tt_code_callable((const void *)handler)) {
        for (const auto &kv : *cancelled) {
            DPNMSG_ASYNC_OP_COMPLETE_ msg = {
                sizeof(msg), kv.first, kv.second, (HRESULT)0x80158650 /* DPNERR_USERCANCEL */
            };
            tt::AppCall app;
            handler(uctx, 0xFFFF0003u /* DPN_MSGID_ASYNC_OP_COMPLETE */, &msg);
        }
    }
    can_undo.end();
    delete cancelled;
    self_undo.end();
    dp8net_Release(s);
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_ReturnBuffer(DP8NetObj *s, DWORD hBuf, DWORD)
{
    void *ptr = nullptr;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPNERR_UNINITIALIZED_;
        auto it = s->pending_bufs.find(hBuf);
        if (it != s->pending_bufs.end()) {
            ptr = it->second;
            s->pending_bufs.erase(it);
        }
    }
    if (ptr) tt_heap_free(ptr);
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_EnumHosts(DP8NetObj *s, void *pAppDesc, void *pHostAddr, void *, void *, DWORD dwUserDataSize, DWORD dwEnumCount, DWORD, DWORD, void *pvUserContext, DWORD *pAsyncHandle, DWORD dwFlags)
{
    if (!pAppDesc || !tt_mem_readable(pAppDesc, sizeof(DWORD))) return E_POINTER;
    const bool sync = (dwFlags & 0x80000000u) != 0; /* DPNENUMHOSTS_SYNC */
    if (sync && pAsyncHandle) return E_INVALIDARG;
    if (dwUserDataSize > 983) return (HRESULT)0x80158210; /* DPNERR_ENUMQUERYTOOLARGE */
    DWORD desc_sz = 0;
    if (!tt_probe_peek_copy(&desc_sz, pAppDesc, sizeof(DWORD))) return E_POINTER;
    GUID want_app = {};
    bool have_app = false;
    if (desc_sz >= 40 && tt_mem_readable(pAppDesc, 40) &&
        tt_probe_peek_copy(&want_app, (const BYTE *)pAppDesc + 24, sizeof(GUID))) {
        static const GUID kZeroGuid = {};
        have_app = !tt_guid_eq(want_app, kZeroGuid);
    }
    DWORD want_port = dp8addr_extract_port(pHostAddr);
    if (!sync && pAsyncHandle && !tt_mem_writable(pAsyncHandle, sizeof(DWORD))) return E_POINTER;
    PFNDPNMESSAGEHANDLER_ handler = nullptr;
    void *uctx = nullptr;
    DWORD async_h = 0;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPNERR_UNINITIALIZED_;
        handler = (PFNDPNMESSAGEHANDLER_)s->msg_handler;
        uctx = s->user_ctx;
        if (!sync) {
            if (!tt::try_alloc_probe(sizeof(decltype(s->async_ops)::value_type) + sizeof(void *) * 4u + 64u))
                return E_OUTOFMEMORY;
            async_h = s->next_id++;
            s->async_ops[async_h] = pvUserContext;
        }
    }
    if (!sync && pAsyncHandle && !tt_probe_poke_copy(pAsyncHandle, &async_h, sizeof async_h)) {
        tt::SysvScopedLock l(s->mtx);
        auto it = s->async_ops.find(async_h);
        if (it != s->async_ops.end() && it->second == pvUserContext) s->async_ops.erase(it);
        return E_POINTER;
    }
    DP8AppDescCopy match_desc;
    {
        tt::SysvScopedLock hl(g_dp8_hosts_mtx);
        for (const auto &e : g_dp8_hosts) {
            if (want_port != 0 && e.port != want_port) continue;
            if (have_app && !tt_guid_eq(e.app_guid, want_app)) continue;
            match_desc = e.app_desc;
            break;
        }
    }
    if (match_desc.valid && handler && tt_code_callable((const void *)handler)) {
        auto align8 = [](size_t n) -> size_t { return (n + 7u) & ~size_t(7u); };
        size_t off_sn   = align8(sizeof(DPN_APPLICATION_DESC_));
        size_t sn_bytes = match_desc.session_name.size() * sizeof(WCHAR);
        size_t off_pw   = align8(off_sn + sn_bytes);
        size_t pw_bytes = match_desc.password.size() * sizeof(WCHAR);
        size_t off_res  = align8(off_pw + pw_bytes);
        size_t res_bytes = match_desc.reserved_data.size();
        size_t off_ares = align8(off_res + res_bytes);
        size_t ares_bytes = match_desc.app_reserved_data.size();
        BYTE *gdesc_raw = (BYTE *)tt_heap_alloc(off_ares + ares_bytes, true);
        if (gdesc_raw) {
            auto *gdesc = (DPN_APPLICATION_DESC_ *)gdesc_raw;
            *gdesc = match_desc.desc;
            gdesc->pwszSessionName = nullptr;
            gdesc->pwszPassword = nullptr;
            gdesc->pvReservedData = nullptr;
            gdesc->pvApplicationReservedData = nullptr;
            if (sn_bytes) { memcpy(gdesc_raw + off_sn, match_desc.session_name.data(), sn_bytes); gdesc->pwszSessionName = (WCHAR *)(gdesc_raw + off_sn); }
            if (pw_bytes) { memcpy(gdesc_raw + off_pw, match_desc.password.data(), pw_bytes); gdesc->pwszPassword = (WCHAR *)(gdesc_raw + off_pw); }
            if (res_bytes) { memcpy(gdesc_raw + off_res, match_desc.reserved_data.data(), res_bytes); gdesc->pvReservedData = gdesc_raw + off_res; }
            if (ares_bytes) { memcpy(gdesc_raw + off_ares, match_desc.app_reserved_data.data(), ares_bytes); gdesc->pvApplicationReservedData = gdesc_raw + off_ares; }
            match_desc.session_name.clear(); match_desc.session_name.shrink_to_fit();
            match_desc.password.clear(); match_desc.password.shrink_to_fit();
            match_desc.reserved_data.clear(); match_desc.reserved_data.shrink_to_fit();
            match_desc.app_reserved_data.clear(); match_desc.app_reserved_data.shrink_to_fit();
            DP8AddressObj *sender = dp8addr_create_obj();
            DP8AddressObj *dev = dp8addr_create_obj();
            dp8net_AddRef(s);
            tt::UnwindUndo self_undo(s, [](void *p) { dp8net_Release((DP8NetObj *)p); });
            tt::UnwindUndo desc_undo(gdesc_raw, [](void *p) { tt_heap_free(p); });
            tt::UnwindUndo snd_undo(sender, [](void *p) { if (p) dp8addr_Release((DP8AddressObj *)p); });
            tt::UnwindUndo dev_undo(dev, [](void *p) { if (p) dp8addr_Release((DP8AddressObj *)p); });
            if (sender && dev) {
                static const char16_t k_lo[] = u"127.0.0.1";
                dp8addr_add_comp_locked(sender, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
                dp8addr_add_comp_locked(sender, "hostname", k_lo, sizeof(k_lo), DPNA_DATATYPE_STRING_);
                dp8addr_add_comp_locked(dev, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
                DPNMSG_ENUM_HOSTS_RESPONSE_ resp = {};
                resp.dwSize = sizeof(resp);
                resp.pAddressSender = sender;
                resp.pAddressDevice = dev;
                resp.pApplicationDescription = gdesc;
                resp.pvUserContext = pvUserContext;
                int reps = sync ? (dwEnumCount >= 2 ? 2 : 1) : 1;
                for (int i = 0; i < reps; i++) {
                    tt::AppCall app;
                    handler(uctx, 0xFFFF000Bu /* DPN_MSGID_ENUM_HOSTS_RESPONSE */, &resp);
                }
            }
            dev_undo.end();
            snd_undo.end();
            desc_undo.end();
            if (dev) dp8addr_Release(dev);
            if (sender) dp8addr_Release(sender);
            tt_heap_free(gdesc_raw);
            self_undo.end();
            dp8net_Release(s);
        }
    }
    return sync ? DPN_OK_ : (HRESULT)0x0015800E; /* DPNSUCCESS_PENDING */
}
struct DPN_BUFFER_DESC_ {
    DWORD dwBufferSize;
    BYTE *pBufferData;
};
static_assert(sizeof(DPN_BUFFER_DESC_) == (TT_64 ? 16 : 8), "DPN_BUFFER_DESC ABI");
struct DPNMSG_RECEIVE_ {
    DWORD dwSize;
    DWORD dpnidSender;
    void *pvPlayerContext;
    BYTE *pReceiveData;
    DWORD dwReceiveDataSize;
    DWORD hBufferHandle;
};
struct DPNMSG_SEND_COMPLETE_ {
    DWORD   dwSize;
    DWORD   hAsyncOp;
    void   *pvUserContext;
    HRESULT hResultCode;
    DWORD   dwSendTime;
};
struct DPNMSG_CONNECT_COMPLETE_ {
    DWORD   dwSize;
    DWORD   hAsyncOp;
    void   *pvUserContext;
    HRESULT hResultCode;
    void   *pvApplicationReplyData;
    DWORD   dwApplicationReplyDataSize;
    DWORD   dpnidLocal;
};

static void dp8_deliver_create_player(DP8NetObj *target, DWORD player_id)
{
    PFNDPNMESSAGEHANDLER_ handler = nullptr;
    void *uctx = nullptr;
    {
        tt::SysvScopedLock l(target->mtx);
        if (!target->initialized) return;
        handler = (PFNDPNMESSAGEHANDLER_)target->msg_handler;
        uctx = target->user_ctx;
    }
    if (handler && tt_code_callable((const void *)handler)) {
        DPNMSG_CREATE_PLAYER_ cp = { sizeof(cp), player_id, nullptr };
        tt::AppCall app;
        handler(uctx, 0xFFFF0007u /* DPN_MSGID_CREATE_PLAYER */, &cp);
    }
}

static HRESULT dp8net_connect_common(DP8NetObj *s, bool is_peer, const void *pAppDesc, void *pHostAddr, void *pDevAddr,
                                     const void *pvConnectData, DWORD dwConnectDataSize, void *pvAsyncCtx,
                                     DWORD *phAsyncHandle, DWORD dwFlags)
{
    if (!pAppDesc || !pHostAddr || !pDevAddr) return E_POINTER;
    if (!tt_mem_readable(pAppDesc, sizeof(DWORD))) return E_POINTER;
    if (dwConnectDataSize > 0 && (!pvConnectData || !tt_mem_readable(pvConnectData, dwConnectDataSize)))
        return E_POINTER;
    DWORD desc_sz = 0;
    if (!tt_probe_peek_copy(&desc_sz, pAppDesc, sizeof(DWORD))) return E_POINTER;
    GUID want_app = {};
    bool have_app = false;
    if (desc_sz >= 40 && tt_mem_readable(pAppDesc, 40) &&
        tt_probe_peek_copy(&want_app, (const BYTE *)pAppDesc + 24, sizeof(GUID))) {
        static const GUID kZeroGuid = {};
        have_app = !tt_guid_eq(want_app, kZeroGuid);
    }
    DWORD want_port = dp8addr_extract_port(pHostAddr);

    bool sync = (dwFlags & 0x80000000u /* DPNOP_SYNC */) != 0;
    if (!sync && phAsyncHandle && !tt_mem_writable(phAsyncHandle, sizeof(DWORD))) return E_POINTER;

    PFNDPNMESSAGEHANDLER_ handler = nullptr;
    void *uctx = nullptr;
    DWORD op = 0;
    DWORD assigned_id = 2;
    DP8NetObj *pinned_owner = nullptr;
    auto *existing = new (std::nothrow) std::vector<std::pair<DWORD, DP8NetObj *>>();
    if (!existing) return E_OUTOFMEMORY;
    bool oom = false;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) { delete existing; return DPNERR_UNINITIALIZED_; }
        handler = (PFNDPNMESSAGEHANDLER_)s->msg_handler;
        uctx = s->user_ctx;
        op = ++s->next_id;
        tt::SysvScopedLock hl(g_dp8_hosts_mtx);
        dp8_host_unregister_locked(s); /* detach from any previous session before reconnecting */
        for (auto &e : g_dp8_hosts) {
            if (e.owner == s) continue;
            if (want_port != 0 && e.port != want_port) continue;
            if (have_app && !tt_guid_eq(e.app_guid, want_app)) continue;
            if (!dp8net_try_addref(e.owner)) continue;
            pinned_owner = e.owner;
            if (!tt::try_vec_grow(*existing, e.peers.size()) || !tt::try_alloc_probe(sizeof(void *) * 8)) {
                oom = true;
                break;
            }
            assigned_id = e.owner->next_dpnid.fetch_add(1, std::memory_order_relaxed);
            for (const auto &kv : e.peers) {
                if (kv.second && dp8net_try_addref(kv.second)) {
                    existing->push_back(kv);
                }
            }
            e.peers[assigned_id] = s;
            s->session_host = e.owner;
            s->local_dpnid = assigned_id;
            s->connected = true;
            break;
        }
        if (!oom && !s->connected) {
            s->local_dpnid = assigned_id;
            s->connected = true;
        }
    }
    if (pinned_owner) dp8net_Release(pinned_owner);
    if (oom) { delete existing; return E_OUTOFMEMORY; }
    if (!sync && phAsyncHandle) (void)tt::com_poke_u32_ms(phAsyncHandle, op);

    tt::UnwindUndo ex_undo(existing, [](void *p) {
        auto *v = static_cast<std::vector<std::pair<DWORD, DP8NetObj *>> *>(p);
        for (auto &kv : *v) if (kv.second) dp8net_Release(kv.second);
        delete v;
    });
    tt::UnwindUndo self_undo(s, [](void *p) { dp8net_Release((DP8NetObj *)p); });
    dp8net_AddRef(s);

    /* Notify host (and existing peers in peer-to-peer mode) about the newly joined player */
    for (const auto &kv : *existing) {
        if (kv.second && (is_peer || kv.first == 1))
            dp8_deliver_create_player(kv.second, assigned_id);
    }
    if (is_peer) {
        for (const auto &kv : *existing) dp8_deliver_create_player(s, kv.first);
        dp8_deliver_create_player(s, assigned_id);
    }
    if (handler && tt_code_callable((const void *)handler)) {
        DPNMSG_CONNECT_COMPLETE_ cc = {};
        cc.dwSize = sizeof(cc);
        cc.hAsyncOp = sync ? 0 : op;
        cc.pvUserContext = pvAsyncCtx;
        cc.hResultCode = DPN_OK_;
        cc.dpnidLocal = assigned_id;
        { tt::AppCall app; handler(uctx, 0xFFFF0005u /* DPN_MSGID_CONNECT_COMPLETE */, &cc); }
    }
    self_undo.end();
    dp8net_Release(s);
    ex_undo.end();
    for (auto &kv : *existing) if (kv.second) dp8net_Release(kv.second);
    delete existing;
    return sync ? DPN_OK_ : (HRESULT)0x0015800E; /* DPNSUCCESS_PENDING */
}

static HRESULT WINAPI dp8net_ConnectClient(DP8NetObj *s, const void *pAppDesc, void *pHostAddr, void *pDevAddr,
                                           const void *, const void *, const void *pvConnectData, DWORD dwConnectDataSize,
                                           void *pvAsyncCtx, DWORD *phAsyncHandle, DWORD dwFlags)
{
    return dp8net_connect_common(s, false, pAppDesc, pHostAddr, pDevAddr, pvConnectData, dwConnectDataSize, pvAsyncCtx, phAsyncHandle, dwFlags);
}
static HRESULT WINAPI dp8net_ConnectPeer(DP8NetObj *s, const void *pAppDesc, void *pHostAddr, void *pDevAddr,
                                         const void *, const void *, const void *pvConnectData, DWORD dwConnectDataSize,
                                         void *, void *pvAsyncCtx, DWORD *phAsyncHandle, DWORD dwFlags)
{
    return dp8net_connect_common(s, true, pAppDesc, pHostAddr, pDevAddr, pvConnectData, dwConnectDataSize, pvAsyncCtx, phAsyncHandle, dwFlags);
}

static HRESULT dp8net_send_common(DP8NetObj *s, bool to_server_only, DWORD dpnid_target,
                                  const void *pBufDesc, DWORD cBufDesc, void *pvAsyncCtx,
                                  DWORD *phAsyncHandle, DWORD dwFlags)
{
    if (!pBufDesc || cBufDesc == 0) return E_INVALIDARG;
    size_t desc_bytes = 0;
    if (!tt::checked_mul((size_t)cBufDesc, sizeof(DPN_BUFFER_DESC_), &desc_bytes) ||
        !tt_mem_readable(pBufDesc, desc_bytes))
        return E_POINTER;
    bool sync = (dwFlags & 0x80000000u /* DPNSEND_SYNC */) != 0;
    bool no_complete = (dwFlags & 0x0002u /* DPNSEND_NOCOMPLETE */) != 0;
    bool no_loopback = (dwFlags & 0x0008u /* DPNSEND_NOLOOPBACK */) != 0;
    if (!sync && phAsyncHandle && !tt_mem_writable(phAsyncHandle, sizeof(DWORD))) return E_POINTER;

    struct SendState {
        tt::TryBuf payload;
        std::vector<DP8NetObj *> targets;
    };
    auto *state = new (std::nothrow) SendState();
    if (!state) return E_OUTOFMEMORY;
    for (DWORD i = 0; i < cBufDesc; ++i) {
        DPN_BUFFER_DESC_ bd = {};
        if (!tt_peek_copy(&bd, (const BYTE *)pBufDesc + (size_t)i * sizeof(DPN_BUFFER_DESC_), sizeof(bd))) {
            delete state;
            return E_POINTER;
        }
        if (bd.dwBufferSize > 0) {
            size_t old_sz = state->payload.size();
            if (old_sz > 0xFFFFFFFFu - (size_t)bd.dwBufferSize) { delete state; return E_INVALIDARG; }
            if (!bd.pBufferData) { delete state; return E_POINTER; }
            if (!state->payload.resize(old_sz + (size_t)bd.dwBufferSize)) { delete state; return E_OUTOFMEMORY; }
            if (!tt_peek_copy(state->payload.bytes() + old_sz, bd.pBufferData, bd.dwBufferSize)) { delete state; return E_POINTER; }
        }
    }

    PFNDPNMESSAGEHANDLER_ sender_handler = nullptr;
    void *sender_uctx = nullptr;
    DWORD sender_id = 0;
    DWORD op = 0;
    bool found_session = false;
    bool oom = false;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) { delete state; return DPNERR_UNINITIALIZED_; }
        sender_handler = (PFNDPNMESSAGEHANDLER_)s->msg_handler;
        sender_uctx = s->user_ctx;
        sender_id = s->local_dpnid ? s->local_dpnid : 1;
        op = ++s->next_id;
        tt::SysvScopedLock hl(g_dp8_hosts_mtx);
        DP8NetObj *host_key = s->hosting ? s : s->session_host;
        if (host_key) {
            for (const auto &e : g_dp8_hosts) {
                if (e.owner != host_key) continue;
                found_session = true;
                if (to_server_only) {
                    if (e.owner && e.owner != s) {
                        if (!tt::try_vec_grow(state->targets, state->targets.size() + 1u)) { oom = true; break; }
                        if (dp8net_try_addref(e.owner)) state->targets.push_back(e.owner);
                    }
                } else if (dpnid_target == 0 /* DPNID_ALL_PLAYERS_GROUP */) {
                    for (const auto &kv : e.peers) {
                        if (!kv.second) continue;
                        if (kv.second == s && (no_loopback || s->role == DP8Role::Server)) continue;
                        if (!tt::try_vec_grow(state->targets, state->targets.size() + 1u)) { oom = true; break; }
                        if (dp8net_try_addref(kv.second)) state->targets.push_back(kv.second);
                    }
                } else {
                    auto pit = e.peers.find(dpnid_target);
                    if (pit != e.peers.end() && pit->second) {
                        if (!tt::try_vec_grow(state->targets, state->targets.size() + 1u)) { oom = true; break; }
                        if (dp8net_try_addref(pit->second)) state->targets.push_back(pit->second);
                    }
                }
                break;
            }
        }
    }
    if (oom) {
        for (DP8NetObj *t : state->targets) if (t) dp8net_Release(t);
        delete state;
        return E_OUTOFMEMORY;
    }
    if (!to_server_only && dpnid_target != 0 && state->targets.empty() && found_session) {
        delete state;
        return (HRESULT)0x801583A0; /* DPNERR_INVALIDPLAYER */
    }
    if (!sync && phAsyncHandle && !tt::com_poke_u32_ms(phAsyncHandle, op)) {
        for (DP8NetObj *t : state->targets) if (t) dp8net_Release(t);
        delete state;
        return E_POINTER;
    }

    tt::UnwindUndo tgt_undo(state, [](void *p) {
        auto *st = static_cast<SendState *>(p);
        for (DP8NetObj *t : st->targets) if (t) dp8net_Release(t);
        delete st;
    });
    tt::UnwindUndo self_undo(s, [](void *p) { dp8net_Release((DP8NetObj *)p); });
    dp8net_AddRef(s);

    for (DP8NetObj *t : state->targets) {
        PFNDPNMESSAGEHANDLER_ th = nullptr;
        void *tctx = nullptr;
        DWORD bh = 0;
        BYTE *gbuf = (BYTE *)tt_heap_alloc(state->payload.size() ? state->payload.size() : 1u, false);
        if (!gbuf) continue;
        if (state->payload.size()) memcpy(gbuf, state->payload.data(), state->payload.size());
        struct RecvBufGuard { DP8NetObj *t; DWORD bh; };
        auto *rbg = new (std::nothrow) RecvBufGuard{ t, 0 };
        if (!rbg) { tt_heap_free(gbuf); continue; }
        {
            tt::SysvScopedLock tl(t->mtx);
            if (!t->initialized) { delete rbg; tt_heap_free(gbuf); continue; }
            th = (PFNDPNMESSAGEHANDLER_)t->msg_handler;
            tctx = t->user_ctx;
            if (!th || !tt_code_callable((const void *)th) || !dp_map_can_insert(t->pending_bufs)) {
                delete rbg;
                tt_heap_free(gbuf);
                continue;
            }
            bh = ++t->next_id;
            rbg->bh = bh;
            /* Publish in pending_bufs before callback so ReturnBuffer from another thread never misses or leaks. */
            t->pending_bufs.emplace(bh, gbuf);
        }
        tt::UnwindUndo buf_undo(rbg, [](void *p) {
            auto *g = static_cast<RecvBufGuard *>(p);
            RecvBufGuard copy = *g;
            delete g;
            void *to_free = nullptr;
            {
                tt::SysvScopedLock tl(copy.t->mtx);
                auto it = copy.t->pending_bufs.find(copy.bh);
                if (it != copy.t->pending_bufs.end()) {
                    to_free = it->second;
                    copy.t->pending_bufs.erase(it);
                }
            }
            if (to_free) tt_heap_free(to_free);
        });
        DPNMSG_RECEIVE_ rcv = {};
        rcv.dwSize = sizeof(rcv);
        rcv.dpnidSender = sender_id;
        rcv.pReceiveData = gbuf;
        rcv.dwReceiveDataSize = (DWORD)state->payload.size();
        rcv.hBufferHandle = bh;
        HRESULT rhr = DPN_OK_;
        { tt::AppCall app; rhr = th(tctx, 0xFFFF0015u /* DPN_MSGID_RECEIVE */, &rcv); }
        buf_undo.end();
        delete rbg;
        if (rhr != (HRESULT)0x0015800E /* DPNSUCCESS_PENDING */) {
            void *to_free = nullptr;
            {
                tt::SysvScopedLock tl(t->mtx);
                auto it = t->pending_bufs.find(bh);
                if (it != t->pending_bufs.end()) {
                    to_free = it->second;
                    t->pending_bufs.erase(it);
                }
            }
            if (to_free) tt_heap_free(to_free);
        }
    }

    if (!sync && !no_complete && sender_handler && tt_code_callable((const void *)sender_handler)) {
        DPNMSG_SEND_COMPLETE_ sc = {};
        sc.dwSize = sizeof(sc);
        sc.hAsyncOp = op;
        sc.pvUserContext = pvAsyncCtx;
        sc.hResultCode = DPN_OK_;
        sc.dwSendTime = 0;
        { tt::AppCall app; sender_handler(sender_uctx, 0xFFFF0018u /* DPN_MSGID_SEND_COMPLETE */, &sc); }
    }

    self_undo.end();
    dp8net_Release(s);
    tgt_undo.end();
    for (DP8NetObj *t : state->targets) if (t) dp8net_Release(t);
    delete state;
    return sync ? DPN_OK_ : (HRESULT)0x0015800E; /* DPNSUCCESS_PENDING */
}

static HRESULT WINAPI dp8net_SendClient(DP8NetObj *s, const void *pBufDesc, DWORD cBufDesc, DWORD, void *pvAsyncCtx, DWORD *phAsyncHandle, DWORD dwFlags)
{
    return dp8net_send_common(s, true, 1, pBufDesc, cBufDesc, pvAsyncCtx, phAsyncHandle, dwFlags);
}
static HRESULT WINAPI dp8net_SendTo(DP8NetObj *s, DWORD dpnid, const void *pBufDesc, DWORD cBufDesc, DWORD, void *pvAsyncCtx, DWORD *phAsyncHandle, DWORD dwFlags)
{
    return dp8net_send_common(s, false, dpnid, pBufDesc, cBufDesc, pvAsyncCtx, phAsyncHandle, dwFlags);
}
static HRESULT WINAPI dp8net_GetSendQClient(DP8NetObj *s, DWORD *m, DWORD *b, DWORD) { { tt::ScopedLock l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; } if (m) (void)tt::com_poke_u32_ms(m, 0u); if (b) (void)tt::com_poke_u32_ms(b, 0u); return DPN_OK_; }
static HRESULT WINAPI dp8net_GetSendQPeer(DP8NetObj *s, DWORD, DWORD *m, DWORD *b, DWORD) { return dp8net_GetSendQClient(s, m, b, 0); }
static HRESULT WINAPI dp8net_Host(DP8NetObj *s, const void *app, void **rgpDeviceInfo, DWORD cDeviceInfo, const void *, const void *, void *, DWORD)
{
    DWORD sz = 0;
    if (!app || !tt_peek_copy(&sz, app, sizeof(sz))) return E_POINTER;
    std::vector<BYTE> raw_copy;
    if (sz >= 4 && tt_mem_readable(app, sz)) {
        if (!tt::try_vec_grow(raw_copy, sz)) return E_OUTOFMEMORY;
        raw_copy.resize(sz);
        if (!tt_peek_copy(raw_copy.data(), app, sz)) raw_copy.clear();
    }
    DP8AppDescCopy deep = DP8AppDescCopy::from_guest(app);
    DWORD host_port = 0;
    void *dev0 = nullptr;
    if (cDeviceInfo > 0 && rgpDeviceInfo && tt_peek_ptr(rgpDeviceInfo, &dev0))
        host_port = dp8addr_extract_port(dev0);
    PFNDPNMESSAGEHANDLER_ handler = nullptr;
    void *uctx = nullptr;
    DP8HostEntry he;
    he.owner = s;
    he.app_guid = deep.valid ? deep.desc.guidApplication : GUID{};
    he.port = host_port;
    he.app_desc = std::move(deep);
    if (!tt::try_alloc_probe(sizeof(void *) * 8)) return E_OUTOFMEMORY;
    he.peers[1] = s;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPNERR_UNINITIALIZED_;
        {
            tt::SysvScopedLock hl(g_dp8_hosts_mtx);
            if (!tt::try_vec_grow(g_dp8_hosts, g_dp8_hosts.size() + 1u)) return E_OUTOFMEMORY;
            dp8_host_unregister_locked(s);
            s->session_host = s;
            g_dp8_hosts.push_back(std::move(he));
        }
        if (!raw_copy.empty()) s->app_desc = std::move(raw_copy);
        s->hosting = true;
        s->local_dpnid = 1;
        s->next_dpnid.store(2, std::memory_order_relaxed);
        handler = (PFNDPNMESSAGEHANDLER_)s->msg_handler;
        uctx = s->user_ctx;
    }
    if (handler && tt_code_callable((const void *)handler)) {
        tt::UnwindUndo self_undo(s, [](void *p) { dp8net_Release((DP8NetObj *)p); });
        dp8net_AddRef(s);
        DPNMSG_CREATE_PLAYER_ cp = { sizeof(cp), 1, nullptr };
        { tt::AppCall app; handler(uctx, 0xFFFF0007u /* DPN_MSGID_CREATE_PLAYER */, &cp); }
        self_undo.end();
        dp8net_Release(s);
    }
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_GetAppDesc(DP8NetObj *s, void *buf, DWORD *pcb, DWORD)
{
    DWORD have = 0;
    if (!pcb || !tt_mem_writable(pcb, 4) || !tt_probe_peek_copy(&have, pcb, sizeof(DWORD))) return E_POINTER;
    std::vector<BYTE> desc;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPNERR_UNINITIALIZED_;
        if (!s->app_desc.empty()) {
            if (!tt::try_vec_grow(desc, s->app_desc.size())) return E_OUTOFMEMORY;
            desc.assign(s->app_desc.begin(), s->app_desc.end());
        }
    }
    if (desc.empty()) return tt::com_poke_u32_ms(pcb, 0u) ? DPNERR_DOESNOTEXIST_ : E_POINTER;
    DWORD need = (DWORD)desc.size();
    if (!tt::com_poke_u32_ms(pcb, need)) return E_POINTER;
    if (!buf || have < need) return DPNERR_BUFFERTOOSMALL_;
    return tt_probe_poke_copy(buf, desc.data(), need) ? DPN_OK_ : E_POINTER;
}
static HRESULT WINAPI dp8net_SetAppDesc(DP8NetObj *s, const void *app, DWORD)
{
    DWORD sz = 0;
    if (!app || !tt_peek_copy(&sz, app, sizeof(sz))) return E_POINTER;
    std::vector<BYTE> copy;
    if (sz >= 4 && tt_mem_readable(app, sz)) {
        if (!tt::try_vec_grow(copy, sz)) return E_OUTOFMEMORY;
        copy.resize(sz);
        if (!tt_peek_copy(copy.data(), app, sz)) copy.clear();
    }
    tt::SysvScopedLock l(s->mtx);
    if (!s->initialized) return DPNERR_UNINITIALIZED_;
    if (!copy.empty()) s->app_desc = std::move(copy);
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_CreateGroup(DP8NetObj *s, const void *, void *, void *, DWORD *, DWORD)
{
    tt::SysvScopedLock l(s->mtx);
    if (!s->initialized) return DPNERR_UNINITIALIZED_;
    if (!dp_map_can_insert(s->groups)) return E_OUTOFMEMORY;
    s->groups.emplace(s->next_id++, std::vector<BYTE>{});
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_DestroyGroup(DP8NetObj *s, DWORD id, void *, DWORD *, DWORD) { tt::SysvScopedLock l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; s->groups.erase(id); return DPN_OK_; }
static HRESULT WINAPI dp8net_GroupOp(DP8NetObj *s, DWORD, DWORD, void *, DWORD *, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_SetGroupInfo(DP8NetObj *s, DWORD, void *, void *, DWORD *, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetGroupInfo(DP8NetObj *s, DWORD, void *, DWORD *p, DWORD) { if (p) (void)tt::com_poke_u32_ms(p, 0u); tt::ScopedLock l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_EnumPlayersGroups(DP8NetObj *s, DWORD *, DWORD *pc, DWORD) { if (!pc || !tt_mem_writable(pc, 4)) return E_POINTER; { tt::ScopedLock l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; } return tt::com_poke_u32_ms(pc, 0u) ? DPN_OK_ : E_POINTER; }
static HRESULT WINAPI dp8net_EnumGroupMembers(DP8NetObj *s, DWORD, DWORD *, DWORD *pc, DWORD) { return dp8net_EnumPlayersGroups(s, nullptr, pc, 0); }
static HRESULT WINAPI dp8net_SetPeerInfo(DP8NetObj *s, const void *pInfo, void *, DWORD *, DWORD)
{
    DPN_PLAYER_INFO_ pi = {};
    if (!pInfo || !tt_peek_copy(&pi, pInfo, sizeof(pi))) return E_POINTER;
    if (pi.dwSize != sizeof(DPN_PLAYER_INFO_)) return E_INVALIDARG;
    if ((pi.dwInfoFlags & 2u /* DPNINFO_DATA */) && pi.dwDataSize > 0 &&
        (!pi.pvData || !tt_mem_readable(pi.pvData, pi.dwDataSize)))
        return E_POINTER;
    tt::SysvScopedLock l(s->mtx);
    return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_;
}
static HRESULT WINAPI dp8net_GetPeerInfo(DP8NetObj *s, DWORD, void *, DWORD *p, DWORD) { if (p) (void)tt::com_poke_u32_ms(p, 0u); tt::ScopedLock l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetServerInfo(DP8NetObj *s, void *, DWORD *p, DWORD) { return dp8net_GetPeerInfo(s, 0, nullptr, p, 0); }
static HRESULT WINAPI dp8net_GetPeerAddr(DP8NetObj *s, DWORD, void **pp, DWORD) { if (pp) (void)tt::com_clear(pp); tt::ScopedLock l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetServerAddr(DP8NetObj *s, void **pp, DWORD) { return dp8net_GetPeerAddr(s, 0, pp, 0); }
static HRESULT WINAPI dp8net_DestroyPeer(DP8NetObj *s, DWORD, const void *, DWORD, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetCtx(DP8NetObj *s, DWORD, void **pp, DWORD) { if (pp) (void)tt::com_clear(pp); tt::ScopedLock l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetConnInfoPeer(DP8NetObj *s, DWORD, void *, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetConnInfoClient(DP8NetObj *s, void *, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_RegisterLobby(DP8NetObj *s, DWORD, void *, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_TerminateSession(DP8NetObj *s, void *, DWORD, DWORD)
{
    tt::SysvScopedLock l(s->mtx);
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
    pthread_mutex_t         mtx = PTHREAD_MUTEX_INITIALIZER;
    bool               initialized = false;
};

static ULONG WINAPI dp8lob_Release(DP8LobbyObj *self);
static HRESULT WINAPI TT_NOSP dp8lob_QI(DP8LobbyObj *self, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    const GUID &want = self->is_client ? IID_IDirectPlay8LobbyClient_ : IID_IDirectPlay8LobbiedApplication_;
    if (tt_guid_eq(iid, IID_IUnknown_) || tt_guid_eq(iid, want)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        if (!tt::com_poke_ptr_ms(ppv, self)) { dp8lob_Release(self); return E_POINTER; }
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dp8lob_AddRef(DP8LobbyObj *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
[[gnu::noinline]] static ULONG WINAPI dp8lob_Release(DP8LobbyObj *self) { LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) delete self; return (ULONG)r; }
static HRESULT WINAPI dp8lobapp_Init(DP8LobbyObj *s, void *, void *pfn, DWORD *pConn, DWORD)
{
    if (!pfn) return E_POINTER;
    {
        tt::ScopedLock l(s->mtx);
        if (s->initialized) return DPNERR_ALREADYINITIALIZED_;
        s->initialized = true;
    }
    if (pConn) (void)tt::com_poke_u32_ms(pConn, 0u);
    return DPN_OK_;
}
static HRESULT WINAPI dp8lobcli_Init(DP8LobbyObj *s, void *, void *pfn, DWORD)
{
    if (!pfn) return E_POINTER;
    tt::ScopedLock l(s->mtx);
    if (s->initialized) return DPNERR_ALREADYINITIALIZED_;
    s->initialized = true;
    return DPN_OK_;
}
static HRESULT WINAPI dp8lob_Close(DP8LobbyObj *s, DWORD) { tt::ScopedLock l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; s->initialized = false; return DPN_OK_; }
struct DP8ProgReg {
    GUID guid = {};
    std::u16string exe;
    std::u16string cmdline;
    std::u16string curdir;
};
static pthread_mutex_t g_dp8_prog_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::vector<DP8ProgReg> g_dp8_progs;
static std::atomic<DWORD> g_dp8_lob_conn{ 1 };

static bool dp_launch_exe(const std::u16string &exe, const std::u16string &cmdline, const std::u16string &curdir, DWORD *pid_out)
{
    if (exe.empty()) return false;
    struct STARTUPINFOW_ { DWORD cb; WCHAR *res, *desk, *title; DWORD x, y, xs, ys, xc, yc, fill, flags; WORD show, res2; BYTE *res3; HANDLE in, out, err; };
    struct PROCESS_INFO_ { HANDLE hp, ht; DWORD pid, tid; };
    typedef BOOL (WINAPI *cpw_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto pCreateProc = (cpw_t)DPLAY_BUILTIN("kernel32", "CreateProcessW");
    auto pCloseHandle = (ch_t)DPLAY_BUILTIN("kernel32", "CloseHandle");
    if (!pCreateProc) return false;
    STARTUPINFOW_ si = {};
    si.cb = sizeof(si);
    PROCESS_INFO_ pi = {};
    std::vector<WCHAR> cmd_buf;
    if (!cmdline.empty()) {
        cmd_buf.assign(cmdline.begin(), cmdline.end());
        cmd_buf.push_back(0);
    }
    BOOL ok = pCreateProc((const WCHAR *)exe.c_str(), cmd_buf.empty() ? nullptr : cmd_buf.data(),
                          nullptr, nullptr, FALSE, 0, nullptr,
                          curdir.empty() ? nullptr : (const WCHAR *)curdir.c_str(), &si, &pi);
    if (!ok) return false;
    if (pid_out) *pid_out = pi.pid;
    if (pCloseHandle) {
        if (pi.ht) pCloseHandle(pi.ht);
        if (pi.hp) pCloseHandle(pi.hp);
    }
    return true;
}

static HRESULT WINAPI dp8lob_RegProg(DP8LobbyObj *s, void *pDesc, DWORD)
{
    struct DPL_PROGRAM_DESC_ {
        DWORD dwSize, dwFlags;
        GUID guidApplication;
        WCHAR *pwszApplicationName, *pwszCommandLine, *pwszCurrentDirectory, *pwszDescription;
        WCHAR *pwszExecutableFilename, *pwszExecutablePath, *pwszLauncherFilename, *pwszLauncherPath;
    };
    { tt::ScopedLock l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; }
    DPL_PROGRAM_DESC_ d = {};
    if (!pDesc || !tt_probe_peek_copy(&d, pDesc, sizeof(d))) return E_POINTER;
    if (d.dwSize < sizeof(DPL_PROGRAM_DESC_)) return E_INVALIDARG;
    bool oom = false;
    auto read_w = [&oom](const WCHAR *ws) -> std::u16string {
        std::u16string out;
        bool s_oom = false;
        if (!ws) return {};
        if (!tt_peek_guest_wstr(ws, out, false, &s_oom)) {
            if (s_oom) oom = true;
            return {};
        }
        return out;
    };
    std::u16string path = read_w(d.pwszExecutablePath);
    std::u16string file = read_w(d.pwszExecutableFilename);
    if (oom) return E_OUTOFMEMORY;
    std::u16string full = std::move(path);
    if (!file.empty()) {
        bool need_sep = !full.empty() && full.back() != u'\\' && full.back() != u'/';
        size_t need = 0;
        if (__builtin_add_overflow(full.size(), file.size(), &need) ||
            (need_sep && __builtin_add_overflow(need, (size_t)1u, &need)) ||
            !tt::try_str_reserve(full, need))
            return E_OUTOFMEMORY;
        if (need_sep) full.push_back(u'\\');
        full += file;
    }
    DP8ProgReg reg;
    reg.guid = d.guidApplication;
    reg.exe = std::move(full);
    reg.cmdline = read_w(d.pwszCommandLine);
    reg.curdir = read_w(d.pwszCurrentDirectory);
    if (oom) return E_OUTOFMEMORY;
    tt::SysvScopedLock pl(g_dp8_prog_mtx);
    for (auto &e : g_dp8_progs) {
        if (tt_guid_eq(e.guid, reg.guid)) { e = std::move(reg); return DPN_OK_; }
    }
    if (!tt::try_vec_grow(g_dp8_progs, g_dp8_progs.size() + 1u)) return E_OUTOFMEMORY;
    g_dp8_progs.push_back(std::move(reg));
    return DPN_OK_;
}
static HRESULT WINAPI dp8lob_UnregProg(DP8LobbyObj *s, GUID *pguid, DWORD)
{
    { tt::SysvScopedLock l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; }
    GUID g = {};
    if (!tt_probe_read_guid(pguid, &g)) return E_POINTER;
    tt::SysvScopedLock pl(g_dp8_prog_mtx);
    g_dp8_progs.erase(std::remove_if(g_dp8_progs.begin(), g_dp8_progs.end(),
        [&](const DP8ProgReg &e) { return tt_guid_eq(e.guid, g); }), g_dp8_progs.end());
    return DPN_OK_;
}
static HRESULT WINAPI dp8lob_Send(DP8LobbyObj *s, DWORD, BYTE *, DWORD, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lob_SetAvail(DP8LobbyObj *s, BOOL, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lob_UpdateStatus(DP8LobbyObj *s, DWORD, DWORD, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lob_GetConnSettings(DP8LobbyObj *s, DWORD, void *, DWORD *p, DWORD) { if (p) (void)tt::com_poke_u32_ms(p, 0u); tt::ScopedLock l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lob_SetConnSettings(DP8LobbyObj *s, DWORD, const void *, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lobcli_EnumLocal(DP8LobbyObj *s, GUID *, BYTE *, DWORD *pcb, DWORD *pcItems, DWORD)
{
    if (!pcb || !pcItems || !tt_mem_writable(pcb, 4) || !tt_mem_writable(pcItems, 4)) return E_POINTER;
    {
        tt::ScopedLock l(s->mtx);
        if (!s->initialized) return DPNERR_UNINITIALIZED_;
    }
    if (!tt::com_poke_u32_ms(pcb, 0u) || !tt::com_poke_u32_ms(pcItems, 0u)) return E_POINTER;
    return DPN_OK_;
}
static HRESULT WINAPI dp8lobcli_ConnectApp(DP8LobbyObj *s, void *pConnInfo, void *, DWORD *phApp, DWORD, DWORD)
{
    struct DPL_CONNECT_INFO_ {
        DWORD dwSize, dwFlags;
        GUID guidApplication;
        void *pdplConnectionSettings;
        void *pvLobbyConnectData;
        DWORD dwLobbyConnectDataSize;
    };
    { tt::SysvScopedLock l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; }
    DPL_CONNECT_INFO_ ci = {};
    if (!pConnInfo || !tt_probe_peek_copy(&ci, pConnInfo, sizeof(ci))) return E_POINTER;
    if (phApp && !tt_mem_writable(phApp, sizeof(DWORD))) return E_POINTER;
    if (ci.dwSize < sizeof(DPL_CONNECT_INFO_)) return E_INVALIDARG;
    DP8ProgReg found;
    bool ok = false;
    {
        tt::SysvScopedLock pl(g_dp8_prog_mtx);
        for (const auto &e : g_dp8_progs) {
            if (tt_guid_eq(e.guid, ci.guidApplication)) { found = e; ok = true; break; }
        }
    }
    if (!ok) return DPNERR_DOESNOTEXIST_;
    DWORD pid = 0;
    if (!found.exe.empty() && !dp_launch_exe(found.exe, found.cmdline, found.curdir, &pid))
        return E_FAIL;
    DWORD h = g_dp8_lob_conn.fetch_add(1, std::memory_order_relaxed);
    if (phApp && !tt::com_poke_u32_ms(phApp, h)) return E_POINTER;
    return DPN_OK_;
}
static HRESULT WINAPI dp8lobcli_RelApp(DP8LobbyObj *s, DWORD, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }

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
    bool is_local = true;
    bool is_sysplayer = false;
    HANDLE event = nullptr;
    uint32_t tcp_addr_be = 0;
    uint16_t tcp_port_be = 0;
    uint32_t udp_addr_be = 0;
    uint16_t udp_port_be = 0;
    std::string short_name, long_name;
    std::vector<WCHAR> short_name_w, long_name_w;
    std::vector<BYTE> data;
    std::vector<DWORD> members; /* for groups */
};

struct DPMSG_CREATEPLAYERORGROUP_ {
    DWORD dwType;
    DWORD dwPlayerType;
    DWORD dpId;
    DWORD dwCurrentPlayers;
    void *lpData;
    DWORD dwDataSize;
    DPNAME_ dpnName;
    DWORD dpIdParent;
    DWORD dwFlags;
};
struct DPMSG_SETPLAYERORGROUPDATA_ {
    DWORD dwType;
    DWORD dwPlayerType;
    DWORD dpId;
    void *lpData;
    DWORD dwDataSize;
};
struct DPMSG_ADDPLAYERTOGROUP_ {
    DWORD dwType;
    DWORD dpIdGroup;
    DWORD dpIdPlayer;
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
    pthread_mutex_t    mtx = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t    send_mtx = PTHREAD_MUTEX_INITIALIZER;
    bool               initialized = false;
    bool               wsa_started = false;
    bool               session_open = false;
    GUID               sp_guid = {};
    std::vector<BYTE>  session_desc;
    std::map<DWORD, DPPlayer> players;
    std::map<DWORD, DPPlayer> groups;
    DWORD              next_id = 1;
    DWORD              sys_player_id = 0;
    DWORD              cur_players = 0;
    enum class MsgKind : uint8_t { Raw, CreatePlayerOrGroup, AddPlayerToGroup, SetPlayerOrGroupData };
    struct Msg {
        MsgKind kind = MsgKind::Raw;
        DWORD from = 0, to = 0;
        std::vector<BYTE> body;
        DWORD player_type = 0, target_id = 0, group_id = 0, cur_players = 0, parent_id = 0, flags = 0;
        std::string short_a, long_a;
        std::vector<WCHAR> short_w, long_w;
    };
    std::deque<Msg>    inbox;
    struct CachedSession {
        DPSESSIONDESC2_    sd;
        std::vector<WCHAR> name_w;
        std::string        name_a;
        uint32_t           host_addr = 0;
        uint16_t           host_port = 0;
    };
    std::vector<CachedSession> enum_cache;
    /* Persistent SP sockets (kept alive across EnumSessions -> Open -> session messaging) */
    int                listen_fd = -1;
    uint16_t           listen_port_be = 0;
    int                udp_fd = -1;
    uint16_t           udp_port_be = 0;
    int                host_fd = -1;
    std::atomic<bool>  has_host_conn{ false };
    uint32_t           host_addr_be = 0;
    uint16_t           host_port_be = 0;
    uint16_t           host_udp_port_be = 0;
    std::vector<int>   peer_fds;
    /* Host-side lifetime refcount pinning DP4Obj across async_enum_worker & dp4_recv_worker
     * so ~DP4Obj() never destroys mutexes/condvars or frees DP4Obj while a worker is still alive. */
    std::atomic<uint32_t> life_refs{ 1 };
    void add_life_ref() { life_refs.fetch_add(1, std::memory_order_acq_rel); }
    void drop_life_ref() { if (life_refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete this; }
    /* Background session receiver thread + REQUESTPLAYERREPLY rendezvous (lock order: recv_mtx -> send_mtx -> mtx) */
    pthread_mutex_t    recv_mtx = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t     recv_cv = PTHREAD_COND_INITIALIZER;
    int                wake_pipe[2] = { -1, -1 };
    std::atomic<bool>  recv_stop{ false };
    std::atomic<bool>  recv_active{ false };
    pthread_t          recv_thread = {};
    bool               recv_thread_valid = false;
    bool               recv_joining = false;
    bool               recv_worker_alive = false;
    pthread_mutex_t    id_mtx = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t     id_cv = PTHREAD_COND_INITIALIZER;
    bool               id_reply_ready = false;
    DWORD              id_reply_id = 0;
    HRESULT            id_reply_hr = E_FAIL;
    /* Async EnumSessions worker */
    pthread_mutex_t    enum_mtx = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t     enum_cv = PTHREAD_COND_INITIALIZER;
    std::atomic<bool>  enum_stop{ false };
    std::atomic<bool>  enum_running{ false };
    pthread_t          enum_thread = {};
    bool               enum_thread_valid = false;
    bool               enum_joining = false;
    bool               enum_worker_alive = false;
    static void undo_enum_join(void *p) {
        if (!p) return;
        auto *s = static_cast<DP4Obj *>(p);
        tt::PlainLock el(s->enum_mtx);
        s->enum_joining = false;
        if (!s->enum_thread_valid && !s->enum_worker_alive) s->enum_running.store(false, std::memory_order_release);
        pthread_cond_broadcast(&s->enum_cv);
    }
    static void undo_recv_join(void *p) {
        if (!p) return;
        auto *s = static_cast<DP4Obj *>(p);
        tt::PlainLock rl(s->recv_mtx);
        s->recv_joining = false;
        if (!s->recv_thread_valid && !s->recv_worker_alive) s->recv_active.store(false, std::memory_order_release);
        pthread_cond_broadcast(&s->recv_cv);
    }
    void stop_async_enum() {
        pthread_t th = {};
        bool join = false;
        tt::UnwindUndo join_undo(nullptr, undo_enum_join, /*at_end=*/true);
        {
            tt::SysvScopedLock el(enum_mtx);
            enum_stop.store(true, std::memory_order_release);
            while ((enum_joining || (!enum_thread_valid && enum_worker_alive)) && !tt_process_only_exiter())
                tt_cond_wait_look(&enum_cv, &enum_mtx);
            if (enum_joining || (!enum_thread_valid && enum_worker_alive)) return;
            if (enum_thread_valid) {
                th = enum_thread;
                enum_thread_valid = false;
                enum_joining = true;
                join = true;
                join_undo.held(this);
            }
        }
        if (join) pthread_join(th, nullptr);
        {
            tt::SysvScopedLock el(enum_mtx);
            if (join) {
                enum_joining = false;
                join_undo.end();
                pthread_cond_broadcast(&enum_cv);
            }
            if (!enum_thread_valid && !enum_joining && !enum_worker_alive)
                enum_running.store(false, std::memory_order_release);
        }
    }
    static void signal_wake_pipe(int fd) {
        if (fd < 0) return;
        char b = 1;
        ssize_t r;
        do { r = write(fd, &b, 1); } while (r < 0 && errno == EINTR);
        (void)r;
    }
    void stop_recv_thread() {
        pthread_t th = {};
        bool join = false;
        tt::UnwindUndo join_undo(nullptr, undo_recv_join, /*at_end=*/true);
        {
            tt::SysvScopedLock rl(recv_mtx);
            recv_stop.store(true, std::memory_order_release);
            signal_wake_pipe(wake_pipe[1]);
            while ((recv_joining || (!recv_thread_valid && recv_worker_alive)) && !tt_process_only_exiter())
                tt_cond_wait_look(&recv_cv, &recv_mtx);
            if (recv_joining || (!recv_thread_valid && recv_worker_alive)) return;
            if (recv_thread_valid) {
                th = recv_thread;
                recv_thread_valid = false;
                recv_joining = true;
                join = true;
                join_undo.held(this);
            }
        }
        if (join) pthread_join(th, nullptr);
        {
            tt::SysvScopedLock rl(recv_mtx);
            if (join) {
                recv_joining = false;
                join_undo.end();
                pthread_cond_broadcast(&recv_cv);
            }
            if (!recv_thread_valid && !recv_joining && !recv_worker_alive) {
                recv_active.store(false, std::memory_order_release);
                if (wake_pipe[0] >= 0) { close(wake_pipe[0]); wake_pipe[0] = -1; }
                if (wake_pipe[1] >= 0) { close(wake_pipe[1]); wake_pipe[1] = -1; }
            }
        }
    }
    void close_session_sockets() {
        stop_recv_thread();
        bool worker_live = false;
        {
            tt::SysvScopedLock rl(recv_mtx);
            worker_live = recv_worker_alive || recv_joining || recv_thread_valid;
        }
        {
            tt::SysvScopedLock sl(send_mtx);
            if (host_fd >= 0) { close(host_fd); host_fd = -1; }
            has_host_conn.store(false, std::memory_order_release);
        }
        tt::SysvScopedLock l(mtx);
        if (!worker_live) {
            for (int fd : peer_fds) if (fd >= 0) close(fd);
            peer_fds.clear();
        }
        host_addr_be = 0;
        host_port_be = 0;
        host_udp_port_be = 0;
    }
    /* Called on COM ref == 0 on a TEB-bearing Windows thread; defers delete until all workers exit. */
    void shutdown_before_drop() {
        stop_async_enum();
        close_session_sockets();
        bool worker_live = false;
        {
            tt::SysvScopedLock rl(recv_mtx);
            worker_live = recv_worker_alive || recv_joining || recv_thread_valid;
        }
        if (!worker_live) {
            tt::SysvScopedLock l(mtx);
            if (listen_fd >= 0) { close(listen_fd); listen_fd = -1; }
            if (udp_fd >= 0) { close(udp_fd); udp_fd = -1; }
        }
        if (wsa_started) {
            wsa_started = false;
            auto wsa_cleanup = (int (WINAPI *)(void))DPLAY_BUILTIN("ws2_32", "WSACleanup");
            if (wsa_cleanup) wsa_cleanup();
        }
        drop_life_ref();
    }
    /* Runs only when life_refs == 0 (all host worker pthreads have exited); strictly host-only. */
    ~DP4Obj() {
        if (wake_pipe[0] >= 0) { close(wake_pipe[0]); wake_pipe[0] = -1; }
        if (wake_pipe[1] >= 0) { close(wake_pipe[1]); wake_pipe[1] = -1; }
        if (host_fd >= 0) { close(host_fd); host_fd = -1; }
        for (int fd : peer_fds) if (fd >= 0) close(fd);
        peer_fds.clear();
        if (listen_fd >= 0) { close(listen_fd); listen_fd = -1; }
        if (udp_fd >= 0) { close(udp_fd); udp_fd = -1; }
        pthread_cond_destroy(&id_cv);
        pthread_mutex_destroy(&id_mtx);
        pthread_cond_destroy(&recv_cv);
        pthread_mutex_destroy(&recv_mtx);
        pthread_mutex_destroy(&send_mtx);
        pthread_cond_destroy(&enum_cv);
        pthread_mutex_destroy(&enum_mtx);
        pthread_mutex_destroy(&mtx);
    }
};

static DP4Obj *dp4_from_a(void *p)   { return ((DP4SubIface *)p)->parent; }
static DP4Obj *dp4_from_dp1(void *p) { return ((DP4SubIface *)p)->parent; }

static ULONG WINAPI dp4_Release(DP4Obj *self);
static HRESULT WINAPI TT_NOSP dp4_QI(DP4Obj *self, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    if (tt_guid_eq(iid, IID_IDirectPlay_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        if (!tt::com_poke_ptr_ms(ppv, &self->iface_dp1)) { dp4_Release(self); return E_POINTER; }
        return S_OK;
    }
    if (tt_guid_eq(iid, IID_IDirectPlay2A_) || tt_guid_eq(iid, IID_IDirectPlay3A_) || tt_guid_eq(iid, IID_IDirectPlay4A_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        if (!tt::com_poke_ptr_ms(ppv, &self->iface_a)) { dp4_Release(self); return E_POINTER; }
        return S_OK;
    }
    if (tt_guid_eq(iid, IID_IUnknown_) ||
        tt_guid_eq(iid, IID_IDirectPlay2_) || tt_guid_eq(iid, IID_IDirectPlay3_) || tt_guid_eq(iid, IID_IDirectPlay4_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        if (!tt::com_poke_ptr_ms(ppv, self)) { dp4_Release(self); return E_POINTER; }
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dp4_AddRef(DP4Obj *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
[[gnu::noinline]] static ULONG WINAPI dp4_Release(DP4Obj *self) { LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) self->shutdown_before_drop(); return (ULONG)r; }
static bool dp4_send_host(DP4Obj *s, const void *buf, size_t len);
static void dp4_signal_events(const std::vector<HANDLE> &evs)
{
    if (evs.empty()) return;
    auto set_ev = (BOOL (WINAPI *)(HANDLE))DPLAY_BUILTIN("kernel32", "SetEvent");
    if (!set_ev) return;
    for (HANDLE h : evs) if (h) set_ev(h);
}
static bool dp_try_copy_player(DPPlayer &dst, const DPPlayer &src) noexcept
{
    dst.id = src.id;
    dst.flags = src.flags;
    dst.is_local = src.is_local;
    dst.is_sysplayer = src.is_sysplayer;
    dst.event = src.event;
    dst.tcp_addr_be = src.tcp_addr_be;
    dst.tcp_port_be = src.tcp_port_be;
    dst.udp_addr_be = src.udp_addr_be;
    dst.udp_port_be = src.udp_port_be;
    if (!tt::try_str_reserve(dst.short_name, src.short_name.size()) ||
        !tt::try_str_reserve(dst.long_name, src.long_name.size()) ||
        !tt::try_vec_grow(dst.short_name_w, src.short_name_w.size()) ||
        !tt::try_vec_grow(dst.long_name_w, src.long_name_w.size()) ||
        !tt::try_vec_grow(dst.data, src.data.size()) ||
        !tt::try_vec_grow(dst.members, src.members.size()))
        return false;
    dst.short_name = src.short_name;
    dst.long_name = src.long_name;
    dst.short_name_w.assign(src.short_name_w.begin(), src.short_name_w.end());
    dst.long_name_w.assign(src.long_name_w.begin(), src.long_name_w.end());
    dst.data.assign(src.data.begin(), src.data.end());
    dst.members.assign(src.members.begin(), src.members.end());
    return true;
}

static bool dp_try_copy_msg(DP4Obj::Msg &dst, const DP4Obj::Msg &src) noexcept
{
    dst.kind = src.kind;
    dst.from = src.from;
    dst.to = src.to;
    dst.player_type = src.player_type;
    dst.target_id = src.target_id;
    dst.group_id = src.group_id;
    dst.cur_players = src.cur_players;
    dst.parent_id = src.parent_id;
    dst.flags = src.flags;
    if (!tt::try_vec_grow(dst.body, src.body.size()) ||
        !tt::try_str_reserve(dst.short_a, src.short_a.size()) ||
        !tt::try_str_reserve(dst.long_a, src.long_a.size()) ||
        !tt::try_vec_grow(dst.short_w, src.short_w.size()) ||
        !tt::try_vec_grow(dst.long_w, src.long_w.size()))
        return false;
    dst.body.assign(src.body.begin(), src.body.end());
    dst.short_a = src.short_a;
    dst.long_a = src.long_a;
    dst.short_w.assign(src.short_w.begin(), src.short_w.end());
    dst.long_w.assign(src.long_w.begin(), src.long_w.end());
    return true;
}

static HRESULT WINAPI dp4_AddPlayerToGroup(DP4Obj *s, DWORD groupId, DWORD playerId)
{
    std::vector<HANDLE> evs;
    uint16_t lport_be = 0;
    bool send_wire = false;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        auto git = s->groups.find(groupId);
        if (git == s->groups.end()) return DPERR_INVALIDGROUP_;
        if (!s->players.count(playerId)) return DPERR_INVALIDPLAYER_;
        auto &mem = git->second.members;
        bool need_mem = (std::find(mem.begin(), mem.end(), playerId) == mem.end());
        size_t n_notify = 0;
        for (const auto &kv : s->players) {
            if (!kv.second.is_local || kv.second.is_sysplayer) continue;
            n_notify++;
        }
        if ((need_mem && !tt::try_vec_grow(mem, mem.size() + 1u)) ||
            (n_notify && !tt::try_vec_grow(evs, n_notify)) ||
            (n_notify && !tt::try_deque_push_n_ok(s->inbox, n_notify)))
            return E_OUTOFMEMORY;
        if (need_mem) mem.push_back(playerId);
        for (const auto &kv : s->players) {
            if (!kv.second.is_local || kv.second.is_sysplayer) continue;
            DP4Obj::Msg m{};
            m.kind = DP4Obj::MsgKind::AddPlayerToGroup;
            m.from = 0 /* DPID_SYSMSG */;
            m.to = kv.first;
            m.group_id = groupId;
            m.target_id = playerId;
            s->inbox.push_back(std::move(m));
            if (kv.second.event) evs.push_back(kv.second.event);
        }
        lport_be = s->listen_port_be;
        send_wire = s->has_host_conn.load(std::memory_order_acquire);
    }
    dp4_signal_events(evs);
    if (send_wire) {
        #pragma pack(push, 1)
        struct {
            uint32_t mixed;
            uint16_t sin_family, sin_port;
            uint32_t sin_addr;
            uint8_t  sin_zero[8];
            uint32_t magic;
            uint16_t command, version;
            uint32_t toId, playerId, groupId, createOffset, passwordOffset;
        } pkt{};
        #pragma pack(pop)
        pkt.mixed = 0xfab00000u + (uint32_t)sizeof(pkt);
        pkt.sin_family = AF_INET;
        pkt.sin_port = lport_be;
        pkt.magic = 0x79616c70u;
        pkt.command = 13;
        pkt.version = 14;
        pkt.playerId = playerId;
        pkt.groupId = groupId;
        dp4_send_host(s, &pkt, sizeof(pkt));
    }
    return DP_OK_;
}
static HRESULT WINAPI dp4_Close(DP4Obj *s)
{
    s->close_session_sockets();
    tt::SysvScopedLock l(s->mtx);
    s->session_open = false;
    s->players.clear();
    s->groups.clear();
    s->inbox.clear();
    s->sys_player_id = 0;
    s->cur_players = 0;
    return DP_OK_;
}
static bool dp_read_name(const void *name_ptr, bool ansi, DPPlayer &dst)
{
    if (!name_ptr) return true;
    DPNAME_ dn{};
    if (!tt_peek_copy(&dn, name_ptr, sizeof(dn))) return true;
    if (ansi) {
        if (dn.lpszShortNameA) {
            std::string a;
            bool oom = false;
            if (!tt_peek_guest_astr(dn.lpszShortNameA, a, false, &oom)) { if (oom) return false; }
            else {
                size_t wn = 0;
                if (!a.empty()) {
                    if (!tt::checked_add(a.size(), (size_t)1u, &wn) || !tt::try_vec_grow(dst.short_name_w, wn))
                        return false;
                    for (unsigned char c : a) dst.short_name_w.push_back((WCHAR)c);
                    dst.short_name_w.push_back(0);
                }
                dst.short_name = std::move(a);
            }
        }
        if (dn.lpszLongNameA) {
            std::string a;
            bool oom = false;
            if (!tt_peek_guest_astr(dn.lpszLongNameA, a, false, &oom)) { if (oom) return false; }
            else {
                size_t wn = 0;
                if (!a.empty()) {
                    if (!tt::checked_add(a.size(), (size_t)1u, &wn) || !tt::try_vec_grow(dst.long_name_w, wn))
                        return false;
                    for (unsigned char c : a) dst.long_name_w.push_back((WCHAR)c);
                    dst.long_name_w.push_back(0);
                }
                dst.long_name = std::move(a);
            }
        }
    } else {
        if (dn.lpszShortName) {
            std::u16string w;
            bool oom = false;
            if (!tt_peek_guest_wstr(dn.lpszShortName, w, false, &oom)) { if (oom) return false; }
            else if (!w.empty()) {
                size_t wn = 0;
                if (!tt::checked_add(w.size(), (size_t)1u, &wn) ||
                    !tt::try_vec_grow(dst.short_name_w, wn) ||
                    !tt::try_str_reserve(dst.short_name, w.size()))
                    return false;
                for (char16_t c : w) {
                    dst.short_name_w.push_back((WCHAR)c);
                    dst.short_name.push_back(c < 0x80 ? (char)c : '?');
                }
                dst.short_name_w.push_back(0);
            }
        }
        if (dn.lpszLongName) {
            std::u16string w;
            bool oom = false;
            if (!tt_peek_guest_wstr(dn.lpszLongName, w, false, &oom)) { if (oom) return false; }
            else if (!w.empty()) {
                size_t wn = 0;
                if (!tt::checked_add(w.size(), (size_t)1u, &wn) ||
                    !tt::try_vec_grow(dst.long_name_w, wn) ||
                    !tt::try_str_reserve(dst.long_name, w.size()))
                    return false;
                for (char16_t c : w) {
                    dst.long_name_w.push_back((WCHAR)c);
                    dst.long_name.push_back(c < 0x80 ? (char)c : '?');
                }
                dst.long_name_w.push_back(0);
            }
        }
    }
    return true;
}

static HRESULT dp4_create_group_impl(DP4Obj *s, DWORD *pid, void *name_ptr, void *data, DWORD sz, DWORD flags, bool ansi)
{
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        if (!s->session_open) return DPERR_INVALIDPARAMS_;
    }
    if (!pid || !tt_mem_writable(pid, 4)) return DPERR_INVALIDPARAMS_;
    DPPlayer g;
    g.flags = flags | 0x8u /* DPPLAYER_LOCAL */;
    if (!dp_read_name(name_ptr, ansi, g)) return E_OUTOFMEMORY;
    HRESULT hr = dp_copy_guest_bytes(data, sz, g.data, E_POINTER);
    if (hr < 0) return hr;
    DWORD id = 0;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        if (!s->session_open) return DPERR_INVALIDPARAMS_;
        if (!tt::try_alloc_probe(sizeof(decltype(s->groups)::value_type) + sizeof(void *) * 4u + 64u))
            return E_OUTOFMEMORY;
        id = s->next_id++;
        g.id = id;
        s->groups.emplace(id, std::move(g));
    }
    if (!tt_poke_copy(pid, &id, sizeof(id))) {
        DPPlayer dropped;
        {
            tt::SysvScopedLock l(s->mtx);
            auto it = s->groups.find(id);
            if (it != s->groups.end()) {
                dropped = std::move(it->second);
                s->groups.erase(it);
            }
        }
        return DPERR_INVALIDPARAMS_;
    }
    return DP_OK_;
}
static HRESULT WINAPI dp4_CreateGroup(DP4Obj *s, DWORD *pid, void *n, void *data, DWORD sz, DWORD f)
{ return dp4_create_group_impl(s, pid, n, data, sz, f, false); }

static HRESULT dp4_wire_create_player(DP4Obj *s, DPPlayer &p, DWORD *out_id);
static HRESULT dp4_create_player_impl(DP4Obj *s, DWORD *pid, void *name_ptr, HANDLE hEvent, void *data, DWORD sz, DWORD flags, bool ansi)
{
    bool has_host = false;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        if (!s->session_open) return DPERR_INVALIDPARAMS_;
        has_host = s->has_host_conn.load(std::memory_order_acquire);
    }
    if (!pid || !tt_mem_writable(pid, 4)) return DPERR_INVALIDPARAMS_;
    DPPlayer p;
    p.flags = flags | 0x8u /* DPPLAYER_LOCAL */;
    p.is_local = true;
    p.is_sysplayer = false;
    p.event = hEvent;
    if (!dp_read_name(name_ptr, ansi, p)) return E_OUTOFMEMORY;
    HRESULT hr = dp_copy_guest_bytes(data, sz, p.data, E_POINTER);
    if (hr < 0) return hr;

    DWORD new_id = 0;
    if (has_host) {
        HRESULT hr = dp4_wire_create_player(s, p, &new_id);
        if (hr != DP_OK_) return hr;
    }

    std::vector<HANDLE> evs;
    std::vector<DP4Obj::Msg> staged;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        if (!s->session_open) return DPERR_INVALIDPARAMS_;
        DWORD cand_id = has_host ? new_id : s->next_id;
        if (s->players.find(cand_id) != s->players.end()) return DPERR_INVALIDPARAMS_;
        size_t n_notify = 0;
        for (const auto &kv : s->players) {
            if (!kv.second.is_local || kv.second.is_sysplayer) continue;
            n_notify++;
        }
        if (n_notify && (!tt::try_vec_grow(staged, n_notify) || !tt::try_vec_grow(evs, n_notify)))
            return E_OUTOFMEMORY;
        p.id = cand_id;
        p.tcp_port_be = s->listen_port_be;
        p.udp_port_be = s->udp_port_be;
        /* Win11: notify existing local players with current player count BEFORE incrementing cur_players. */
        DWORD msg_cur_players = s->cur_players;
        bool oom = false;
        for (const auto &kv : s->players) {
            if (!kv.second.is_local || kv.second.is_sysplayer) continue;
            DP4Obj::Msg m{};
            m.kind = DP4Obj::MsgKind::CreatePlayerOrGroup;
            m.from = 0 /* DPID_SYSMSG */;
            m.to = kv.first;
            m.player_type = 1 /* DPPLAYERTYPE_PLAYER */;
            m.target_id = cand_id;
            m.cur_players = msg_cur_players;
            m.flags = p.flags;
            if (!tt::try_vec_grow(m.body, p.data.size()) ||
                !tt::try_str_reserve(m.short_a, p.short_name.size()) ||
                !tt::try_str_reserve(m.long_a, p.long_name.size()) ||
                !tt::try_vec_grow(m.short_w, p.short_name_w.size()) ||
                !tt::try_vec_grow(m.long_w, p.long_name_w.size())) {
                oom = true;
                break;
            }
            m.body = p.data;
            m.short_a = p.short_name;
            m.long_a = p.long_name;
            m.short_w = p.short_name_w;
            m.long_w = p.long_name_w;
            staged.push_back(std::move(m));
            if (kv.second.event) evs.push_back(kv.second.event);
        }
        if (oom ||
            (n_notify && !tt::try_deque_push_n_ok(s->inbox, n_notify)) ||
            !tt::try_alloc_probe(sizeof(decltype(s->players)::value_type) + sizeof(void *) * 4u + 64u)) {
            l.unlock();
            return E_OUTOFMEMORY;
        }
        if (!has_host) s->next_id++;
        new_id = cand_id;
        for (auto &m : staged) s->inbox.push_back(std::move(m));
        staged.clear();
        s->players.emplace(new_id, std::move(p));
        s->cur_players++;
    }
    if (!tt_poke_copy(pid, &new_id, sizeof(new_id))) {
        DPPlayer dropped;
        {
            tt::SysvScopedLock l(s->mtx);
            auto it = s->players.find(new_id);
            if (it != s->players.end()) {
                dropped = std::move(it->second);
                s->players.erase(it);
                if (s->cur_players > 0) s->cur_players--;
                for (auto mit = s->inbox.begin(); mit != s->inbox.end(); ) {
                    if (mit->kind == DP4Obj::MsgKind::CreatePlayerOrGroup && mit->target_id == new_id) {
                        if (staged.size() < staged.capacity()) staged.push_back(std::move(*mit));
                        mit = s->inbox.erase(mit);
                    } else {
                        ++mit;
                    }
                }
            }
        }
        return DPERR_INVALIDPARAMS_;
    }
    dp4_signal_events(evs);
    return DP_OK_;
}
static HRESULT WINAPI dp4_CreatePlayer(DP4Obj *s, DWORD *pid, void *n, HANDLE e, void *data, DWORD sz, DWORD f)
{ return dp4_create_player_impl(s, pid, n, e, data, sz, f, false); }
static HRESULT WINAPI dp4_DelPlayerFromGroup(DP4Obj *s, DWORD groupId, DWORD playerId)
{
    tt::SysvScopedLock l(s->mtx);
    auto git = s->groups.find(groupId);
    if (git == s->groups.end()) return DPERR_INVALIDGROUP_;
    auto &mem = git->second.members;
    mem.erase(std::remove(mem.begin(), mem.end(), playerId), mem.end());
    return DP_OK_;
}
static HRESULT WINAPI dp4_DestroyGroup(DP4Obj *s, DWORD id) { tt::SysvScopedLock l(s->mtx); return s->groups.erase(id) ? DP_OK_ : DPERR_INVALIDGROUP_; }
static HRESULT WINAPI dp4_DestroyPlayer(DP4Obj *s, DWORD id) { tt::SysvScopedLock l(s->mtx); return s->players.erase(id) ? DP_OK_ : DPERR_INVALIDPLAYER_; }

static HRESULT dp4_enum_group_players_impl(DP4Obj *s, DWORD groupId, GUID *, void *cb_ptr, void *ctx, DWORD flags, bool ansi)
{
    if (!cb_ptr || !tt_code_callable(cb_ptr)) return DPERR_INVALIDPARAMS_;
    auto *snap = new (std::nothrow) std::vector<DPPlayer>();
    if (!snap) return E_OUTOFMEMORY;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) { delete snap; return DPERR_UNINITIALIZED_; }
        if (!s->session_open) { delete snap; return DPERR_NOSESSIONS_; }
        auto git = s->groups.find(groupId);
        if (git == s->groups.end()) { delete snap; return DPERR_INVALIDGROUP_; }
        bool want_local = (flags & 0x8u) != 0, want_remote = (flags & 0x10u) != 0;
        for (DWORD pid : git->second.members) {
            auto pit = s->players.find(pid);
            if (pit == s->players.end() || pit->second.is_sysplayer) continue;
            if (want_local && !want_remote && !pit->second.is_local) continue;
            if (want_remote && !want_local && pit->second.is_local) continue;
            DPPlayer cp;
            if (!dp_try_copy_player(cp, pit->second) || !tt::try_vec_grow(*snap, snap->size() + 1u)) {
                l.unlock();
                delete snap;
                return E_OUTOFMEMORY;
            }
            snap->push_back(std::move(cp));
        }
    }
    size_t name_cap = 0;
    for (const auto &p : *snap) {
        size_t s1 = ansi ? (p.short_name.empty() ? 0u : p.short_name.size() + 1u)
                         : (p.short_name_w.empty() ? 0u : p.short_name_w.size() * sizeof(WCHAR));
        size_t s2 = ansi ? (p.long_name.empty() ? 0u : p.long_name.size() + 1u)
                         : (p.long_name_w.empty() ? 0u : p.long_name_w.size() * sizeof(WCHAR));
        size_t need = ((s1 + 7u) & ~size_t(7u)) + s2;
        if (need > name_cap) name_cap = need;
    }
    BYTE *gbuf = name_cap ? (BYTE *)tt_heap_alloc(name_cap, false) : nullptr;
    if (name_cap && !gbuf) { delete snap; return E_OUTOFMEMORY; }
    tt::UnwindUndo self_undo(s, [](void *p) { dp4_Release((DP4Obj *)p); });
    dp4_AddRef(s);
    tt::UnwindUndo snap_undo(snap, [](void *p) { delete static_cast<std::vector<DPPlayer> *>(p); });
    tt::UnwindUndo gbuf_undo(gbuf, [](void *p) { if (p) tt_heap_free(p); });
    using EnumPlayersCb = BOOL (WINAPI *)(DWORD, DWORD, const DPNAME_ *, DWORD, void *);
    auto cb = (EnumPlayersCb)cb_ptr;
    for (auto &p : *snap) {
        DPNAME_ dn{};
        dn.dwSize = sizeof(dn);
        if (ansi) {
            size_t s1 = p.short_name.empty() ? 0u : p.short_name.size() + 1u;
            size_t s2 = p.long_name.empty() ? 0u : p.long_name.size() + 1u;
            if (s1) { memcpy(gbuf, p.short_name.c_str(), s1); dn.lpszShortNameA = (char *)gbuf; }
            if (s2) { size_t off2 = (s1 + 7u) & ~size_t(7u); memcpy(gbuf + off2, p.long_name.c_str(), s2); dn.lpszLongNameA = (char *)(gbuf + off2); }
        } else {
            size_t s1 = p.short_name_w.empty() ? 0u : p.short_name_w.size() * sizeof(WCHAR);
            size_t s2 = p.long_name_w.empty() ? 0u : p.long_name_w.size() * sizeof(WCHAR);
            if (s1) { memcpy(gbuf, p.short_name_w.data(), s1); dn.lpszShortName = (WCHAR *)gbuf; }
            if (s2) { size_t off2 = (s1 + 7u) & ~size_t(7u); memcpy(gbuf + off2, p.long_name_w.data(), s2); dn.lpszLongName = (WCHAR *)(gbuf + off2); }
        }
        DWORD cb_flags = p.is_local ? p.flags : ((p.flags & ~0x8u) | 0x10u);
        BOOL cont;
        { tt::AppCall app; cont = cb(p.id, 1u /* DPPLAYERTYPE_PLAYER */, &dn, cb_flags, ctx); }
        if (!cont) break;
    }
    gbuf_undo.end();
    if (gbuf) tt_heap_free(gbuf);
    snap_undo.end();
    delete snap;
    self_undo.end();
    dp4_Release(s);
    return DP_OK_;
}
static HRESULT WINAPI dp4_EnumGroupPlayers(DP4Obj *s, DWORD g, GUID *i, void *cb, void *ctx, DWORD f)
{ return dp4_enum_group_players_impl(s, g, i, cb, ctx, f, false); }

static HRESULT dp4_enum_players_or_groups_impl(DP4Obj *s, GUID *, void *cb_ptr, void *ctx, DWORD flags, bool is_group, bool ansi)
{
    if (!cb_ptr || !tt_code_callable(cb_ptr)) return DPERR_INVALIDPARAMS_;
    auto *snap = new (std::nothrow) std::vector<DPPlayer>();
    if (!snap) return E_OUTOFMEMORY;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) { delete snap; return DPERR_UNINITIALIZED_; }
        if (!s->session_open) { delete snap; return DPERR_NOSESSIONS_; }
        bool want_local = (flags & 0x8u) != 0, want_remote = (flags & 0x10u) != 0;
        const auto &src = is_group ? s->groups : s->players;
        if (!src.empty() && !tt::try_vec_grow(*snap, src.size())) {
            l.unlock();
            delete snap;
            return E_OUTOFMEMORY;
        }
        for (const auto &kv : src) {
            if (kv.second.is_sysplayer) continue;
            if (want_local && !want_remote && !kv.second.is_local) continue;
            if (want_remote && !want_local && kv.second.is_local) continue;
            DPPlayer cp;
            if (!dp_try_copy_player(cp, kv.second)) {
                l.unlock();
                delete snap;
                return E_OUTOFMEMORY;
            }
            snap->push_back(std::move(cp));
        }
    }
    size_t name_cap = 0;
    for (const auto &p : *snap) {
        size_t s1 = ansi ? (p.short_name.empty() ? 0u : p.short_name.size() + 1u)
                         : (p.short_name_w.empty() ? 0u : p.short_name_w.size() * sizeof(WCHAR));
        size_t s2 = ansi ? (p.long_name.empty() ? 0u : p.long_name.size() + 1u)
                         : (p.long_name_w.empty() ? 0u : p.long_name_w.size() * sizeof(WCHAR));
        size_t need = ((s1 + 7u) & ~size_t(7u)) + s2;
        if (need > name_cap) name_cap = need;
    }
    BYTE *gbuf = name_cap ? (BYTE *)tt_heap_alloc(name_cap, false) : nullptr;
    if (name_cap && !gbuf) { delete snap; return E_OUTOFMEMORY; }
    tt::UnwindUndo self_undo(s, [](void *p) { dp4_Release((DP4Obj *)p); });
    dp4_AddRef(s);
    tt::UnwindUndo snap_undo(snap, [](void *p) { delete static_cast<std::vector<DPPlayer> *>(p); });
    tt::UnwindUndo gbuf_undo(gbuf, [](void *p) { if (p) tt_heap_free(p); });
    using EnumPlayersCb = BOOL (WINAPI *)(DWORD, DWORD, const DPNAME_ *, DWORD, void *);
    auto cb = (EnumPlayersCb)cb_ptr;
    for (auto &p : *snap) {
        DPNAME_ dn{};
        dn.dwSize = sizeof(dn);
        if (ansi) {
            size_t s1 = p.short_name.empty() ? 0u : p.short_name.size() + 1u;
            size_t s2 = p.long_name.empty() ? 0u : p.long_name.size() + 1u;
            if (s1) { memcpy(gbuf, p.short_name.c_str(), s1); dn.lpszShortNameA = (char *)gbuf; }
            if (s2) { size_t off2 = (s1 + 7u) & ~size_t(7u); memcpy(gbuf + off2, p.long_name.c_str(), s2); dn.lpszLongNameA = (char *)(gbuf + off2); }
        } else {
            size_t s1 = p.short_name_w.empty() ? 0u : p.short_name_w.size() * sizeof(WCHAR);
            size_t s2 = p.long_name_w.empty() ? 0u : p.long_name_w.size() * sizeof(WCHAR);
            if (s1) { memcpy(gbuf, p.short_name_w.data(), s1); dn.lpszShortName = (WCHAR *)gbuf; }
            if (s2) { size_t off2 = (s1 + 7u) & ~size_t(7u); memcpy(gbuf + off2, p.long_name_w.data(), s2); dn.lpszLongName = (WCHAR *)(gbuf + off2); }
        }
        DWORD cb_flags = p.is_local ? p.flags : ((p.flags & ~0x8u) | 0x10u);
        BOOL cont;
        { tt::AppCall app; cont = cb(p.id, is_group ? 0u /* DPPLAYERTYPE_GROUP */ : 1u /* DPPLAYERTYPE_PLAYER */, &dn, cb_flags, ctx); }
        if (!cont)
            break;
    }
    gbuf_undo.end();
    if (gbuf) tt_heap_free(gbuf);
    snap_undo.end();
    delete snap;
    self_undo.end();
    dp4_Release(s);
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

static void dp4_merge_cache_entry(DP4Obj *s, const DP4Obj::CachedSession &cs)
{
    DP4Obj::CachedSession copy;
    copy.sd = cs.sd;
    copy.host_addr = cs.host_addr;
    copy.host_port = cs.host_port;
    if (!cs.name_w.empty()) {
        if (!tt::try_vec_grow(copy.name_w, cs.name_w.size())) return;
        copy.name_w.assign(cs.name_w.begin(), cs.name_w.end());
    }
    if (!cs.name_a.empty()) {
        if (!tt::try_str_reserve(copy.name_a, cs.name_a.size())) return;
        copy.name_a.assign(cs.name_a);
    }
    tt::SysvScopedLock l(s->mtx);
    for (auto &ex : s->enum_cache) {
        if (tt_guid_eq(ex.sd.guidInstance, copy.sd.guidInstance)) {
            ex = std::move(copy);
            return;
        }
    }
    if (!tt::try_vec_grow(s->enum_cache, s->enum_cache.size() + 1u)) return;
    s->enum_cache.push_back(std::move(copy));
}

static void dp4_collect_tcp_replies(int lsock, int64_t wait_ms, std::atomic<bool> *stop_flag,
                                    std::vector<DP4Obj::CachedSession> &out, std::vector<int> *keep_peers = nullptr,
                                    DP4Obj *live_owner = nullptr)
{
    constexpr size_t buf_cap = 8192;
    std::unique_ptr<uint8_t[]> buf(new (std::nothrow) uint8_t[buf_cap]);
    if (!buf) return;
    int64_t deadline = dp_now_ms() + wait_ms;
    for (;;) {
        if ((stop_flag && stop_flag->load(std::memory_order_acquire)) ||
            __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) break;
        int64_t rem = deadline - dp_now_ms();
        if (rem <= 0) break;
        int slice = (stop_flag && rem > 25) ? 25 : (rem > INT_MAX ? INT_MAX : (int)rem);
        struct pollfd pfd{};
        pfd.fd = lsock;
        pfd.events = POLLIN;
        int pr = tt_poll_eintr(&pfd, 1, slice);
        if (pr < 0) break;
        if (pr == 0) continue;
        if (!(pfd.revents & POLLIN)) break;

        int csock = -1;
        for (;;) {
            csock = accept4(lsock, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (csock < 0 && errno == EINTR) continue;
            break;
        }
        if (csock < 0) { if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) usleep(10000); continue; }

        size_t got = 0;
        bool peer_closed = false;
        int64_t idle_ms = keep_peers ? 25 : 80;
        int64_t rdead = dp_now_ms() + idle_ms;
        while (got < buf_cap) {
            if ((stop_flag && stop_flag->load(std::memory_order_acquire)) ||
                __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) break;
            int64_t rrem = rdead - dp_now_ms();
            if (rrem <= 0) break;
            int rpr = tt_poll_fd_eintr(csock, POLLIN, rrem > INT_MAX ? INT_MAX : (int)rrem);
            if (rpr <= 0) break;
            ssize_t n = recv(csock, buf.get() + got, buf_cap - got, 0);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                peer_closed = true;
                break;
            }
            if (n == 0) { peer_closed = true; break; }
            got += (size_t)n;
            /* If we got a complete frame and keep_peers is active, allow brief time for any back-to-back reply */
            rdead = dp_now_ms() + (keep_peers ? 15 : 40);
        }
        if (keep_peers && !peer_closed) keep_peers->push_back(csock);
        else close(csock);

        size_t off = 0;
        while (off + sizeof(DP_SpHeader_) + sizeof(DP_EnumReply_) <= got) {
            DP_SpHeader_ sp_hdr{};
            memcpy(&sp_hdr, buf.get() + off, sizeof(sp_hdr));
            size_t msg_len = (size_t)(sp_hdr.mixed & 0xFFFFFu);
            if (msg_len < sizeof(DP_SpHeader_) + sizeof(DP_EnumReply_) || off + msg_len > got)
                msg_len = got - off;

            DP_EnumReply_ rep{};
            memcpy(&rep, buf.get() + off + sizeof(DP_SpHeader_), sizeof(rep));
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
                size_t max_chars = avail < 255 ? avail : 255;
                if (!tt::try_vec_grow(cs.name_w, max_chars + 1u) || !tt::try_str_reserve(cs.name_a, max_chars)) {
                    off += msg_len;
                    continue;
                }
                for (size_t i = 0; i < max_chars; i++) {
                    WCHAR c = 0;
                    memcpy(&c, buf.get() + name_off + i * 2, 2);
                    if (!c) break;
                    cs.name_w.push_back(c);
                    cs.name_a.push_back(c < 0x80 ? (char)c : '?');
                }
            }
            if (!tt::try_vec_grow(cs.name_w, cs.name_w.size() + 1u)) {
                off += msg_len;
                continue;
            }
            cs.name_w.push_back(0);

            DP4Obj::CachedSession *stored = nullptr;
            for (auto &ex : out) {
                if (tt_guid_eq(ex.sd.guidInstance, cs.sd.guidInstance)) {
                    ex = std::move(cs);
                    stored = &ex;
                    break;
                }
            }
            if (!stored) {
                if (!tt::try_vec_grow(out, out.size() + 1u)) {
                    off += msg_len;
                    continue;
                }
                out.push_back(std::move(cs));
                stored = &out.back();
            }
            if (live_owner) dp4_merge_cache_entry(live_owner, *stored);
            off += msg_len;
        }
    }
}

static bool dp4_ensure_sp_sockets(DP4Obj *s)
{
    tt::SysvScopedLock l(s->mtx);
    if (s->listen_fd < 0) {
        struct sockaddr_in laddr{};
        int fd = dp4_open_enum_listener(&laddr);
        if (fd < 0) return false;
        s->listen_fd = fd;
        s->listen_port_be = laddr.sin_port;
    }
    if (s->udp_fd < 0) {
        int ufd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (ufd >= 0) {
            struct sockaddr_in uaddr{};
            uaddr.sin_family = AF_INET;
            uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            bool bound = false;
            for (uint16_t p = 2350; p <= 2399; p++) {
                uaddr.sin_port = htons(p);
                if (bind(ufd, (struct sockaddr *)&uaddr, sizeof(uaddr)) == 0) { bound = true; break; }
            }
            if (!bound) {
                uaddr.sin_port = 0;
                bind(ufd, (struct sockaddr *)&uaddr, sizeof(uaddr));
            }
            socklen_t ulen = sizeof(uaddr);
            getsockname(ufd, (struct sockaddr *)&uaddr, &ulen);
            s->udp_fd = ufd;
            s->udp_port_be = uaddr.sin_port;
        }
    }
    return true;
}

static HRESULT dp4_enum_sessions_impl(DP4Obj *s, void *dpsd_ptr, DWORD timeout, void *cb_ptr, void *ctx, DWORD flags, bool ansi)
{
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
    }
    DWORD sz = 0;
    if (!dpsd_ptr || (!cb_ptr && !(flags & 0x20u)) || (cb_ptr && !tt_code_callable(cb_ptr)) || !tt_probe_peek_copy(&sz, dpsd_ptr, sizeof(DWORD))) return E_INVALIDARG;
    if (sz != sizeof(DPSESSIONDESC2_) || !tt_mem_readable(dpsd_ptr, sizeof(DPSESSIONDESC2_))) return E_INVALIDARG;
    if (flags & ~0xF3u) return E_INVALIDARG;
    using EnumCb = BOOL (WINAPI *)(const DPSESSIONDESC2_ *, DWORD *, DWORD, void *);
    auto cb = (EnumCb)cb_ptr;
    DWORD cb_timeout = timeout ? timeout : 100;
    if (flags & 0x20u /* DPENUMSESSIONS_STOPASYNC */) {
        tt::UnwindUndo self_undo(s, [](void *p) { dp4_Release((DP4Obj *)p); });
        dp4_AddRef(s);
        s->stop_async_enum();
        if (cb) { tt::AppCall app; cb(nullptr, &cb_timeout, 1 /* DPESC_TIMEDOUT */, ctx); }
        self_undo.end();
        dp4_Release(s);
        return DP_OK_;
    }

    DPSESSIONDESC2_ req_sd{};
    if (!tt_probe_peek_copy(&req_sd, dpsd_ptr, sizeof(req_sd))) return E_INVALIDARG;

    std::vector<uint16_t> pw_u16;
    if (ansi && req_sd.lpszPasswordA) {
        std::string a;
        bool oom = false;
        if (!tt_peek_guest_astr(req_sd.lpszPasswordA, a, false, &oom)) { if (oom) return E_OUTOFMEMORY; }
        else if (!a.empty()) {
            size_t need = 0;
            if (!tt::checked_add(a.size(), (size_t)1u, &need) || !tt::try_vec_grow(pw_u16, need))
                return E_OUTOFMEMORY;
            for (unsigned char c : a) pw_u16.push_back((uint16_t)c);
            pw_u16.push_back(0);
        }
    } else if (!ansi && req_sd.lpszPassword) {
        std::u16string w;
        bool oom = false;
        if (!tt_peek_guest_wstr(req_sd.lpszPassword, w, false, &oom)) { if (oom) return E_OUTOFMEMORY; }
        else if (!w.empty()) {
            size_t need = 0;
            if (!tt::checked_add(w.size(), (size_t)1u, &need) || !tt::try_vec_grow(pw_u16, need))
                return E_OUTOFMEMORY;
            for (char16_t c : w) pw_u16.push_back((uint16_t)c);
            pw_u16.push_back(0);
        }
    }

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
        if (lsock >= 0) {
            std::vector<uint8_t> pkt = dp4_build_enum_req_pkt(laddr.sin_port, app_guid, pw_copy, flags);
            int64_t end_ms = dp_now_ms() + 30000;
            while (!s->enum_stop.load(std::memory_order_acquire) &&
                   !__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) &&
                   dp_now_ms() < end_ms) {
                dp4_send_enum_udp(pkt);
                std::vector<DP4Obj::CachedSession> batch;
                dp4_collect_tcp_replies(lsock, (int64_t)period_ms, &s->enum_stop, batch, nullptr, s);
            }
            close(lsock);
        }
        {
            tt::PlainLock el(s->enum_mtx);
            s->enum_worker_alive = false;
            s->enum_running.store(false, std::memory_order_release);
            pthread_cond_broadcast(&s->enum_cv);
        }
        s->drop_life_ref();
        return nullptr;
    };

    if (flags & 0x10u /* DPENUMSESSIONS_ASYNC */) {
        pthread_t old_th = {};
        bool join_old = false;
        {
            tt::UnwindUndo join_undo(nullptr, DP4Obj::undo_enum_join, /*at_end=*/true);
            {
                tt::SysvScopedLock el(s->enum_mtx);
                while (s->enum_joining && !tt_process_only_exiter()) tt_cond_wait_look(&s->enum_cv, &s->enum_mtx);
                if (s->enum_joining) return (HRESULT)0x80004004u /* E_ABORT */;
                if (!s->enum_running.load(std::memory_order_acquire) && s->enum_thread_valid) {
                    old_th = s->enum_thread;
                    s->enum_thread_valid = false;
                    s->enum_joining = true;
                    join_old = true;
                    join_undo.held(s);
                }
            }
            if (join_old) {
                pthread_join(old_th, nullptr);
                tt::SysvScopedLock el(s->enum_mtx);
                s->enum_joining = false;
                join_undo.end();
                pthread_cond_broadcast(&s->enum_cv);
            }
        }
        {
            tt::SysvScopedLock el(s->enum_mtx);
            while ((s->enum_joining || (!s->enum_thread_valid && s->enum_worker_alive)) && !tt_process_only_exiter())
                tt_cond_wait_look(&s->enum_cv, &s->enum_mtx);
            if (s->enum_joining || (!s->enum_thread_valid && s->enum_worker_alive)) return (HRESULT)0x80004004u /* E_ABORT */;
            if (!s->enum_running.load(std::memory_order_acquire) && !s->enum_thread_valid && !s->enum_worker_alive) {
                s->enum_stop.store(false, std::memory_order_release);
                DWORD period_ms = (timeout && timeout >= 50 && timeout <= 200) ? timeout : 80;
                auto *args = new (std::nothrow) AsyncEnumArgs{ s, req_sd.guidApplication, pw_u16, flags, period_ms };
                if (args) {
                    s->add_life_ref();
                    s->enum_worker_alive = true;
                    s->enum_running.store(true, std::memory_order_release);
                    if (pthread_create(&s->enum_thread, nullptr, async_enum_worker, args) == 0) {
                        s->enum_thread_valid = true;
                    } else {
                        s->enum_worker_alive = false;
                        s->enum_running.store(false, std::memory_order_release);
                        delete args;
                        s->drop_life_ref();
                    }
                }
            }
        }
        auto *snap = new (std::nothrow) std::vector<DP4Obj::CachedSession>();
        if (!snap) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(s->mtx);
            *snap = s->enum_cache;
        }
        pw_u16.clear();
        pw_u16.shrink_to_fit();
        size_t name_cap = 0;
        for (const auto &cs : *snap) {
            size_t sz = ansi ? (cs.name_a.size() + 1u)
                             : (cs.name_w.empty() ? sizeof(WCHAR) : cs.name_w.size() * sizeof(WCHAR));
            if (sz > name_cap) name_cap = sz;
        }
        BYTE *gname = name_cap ? (BYTE *)tt_heap_alloc(name_cap, false) : nullptr;
        if (name_cap && !gname) { delete snap; return E_OUTOFMEMORY; }
        tt::UnwindUndo self_undo(s, [](void *p) { dp4_Release((DP4Obj *)p); });
        dp4_AddRef(s);
        tt::UnwindUndo snap_undo(snap, [](void *p) { delete static_cast<std::vector<DP4Obj::CachedSession> *>(p); });
        tt::UnwindUndo gname_undo(gname, [](void *p) { if (p) tt_heap_free(p); });
        bool stopped = false;
        for (auto &cs : *snap) {
            DPSESSIONDESC2_ sd = cs.sd;
            if (ansi) {
                memcpy(gname, cs.name_a.c_str(), cs.name_a.size() + 1u);
                sd.lpszSessionNameA = (char *)gname;
            } else {
                if (!cs.name_w.empty()) memcpy(gname, cs.name_w.data(), cs.name_w.size() * sizeof(WCHAR));
                else memset(gname, 0, sizeof(WCHAR));
                sd.lpszSessionName = (WCHAR *)gname;
            }
            BOOL cont;
            { tt::AppCall app; cont = cb(&sd, &cb_timeout, 0, ctx); }
            if (!cont) { stopped = true; break; }
        }
        if (!stopped) { tt::AppCall app; cb(nullptr, &cb_timeout, 1 /* DPESC_TIMEDOUT */, ctx); }
        gname_undo.end();
        if (gname) tt_heap_free(gname);
        snap_undo.end();
        delete snap;
        self_undo.end();
        dp4_Release(s);
        return DP_OK_;
    }

    s->stop_async_enum();
    bool use_temp_listener = s->recv_active.load(std::memory_order_acquire);
    int lsock = -1;
    uint16_t lport_be = 0;
    if (use_temp_listener) {
        struct sockaddr_in laddr{};
        lsock = dp4_open_enum_listener(&laddr);
        if (lsock < 0) return DP_OK_;
        lport_be = laddr.sin_port;
    } else {
        if (!dp4_ensure_sp_sockets(s)) return DP_OK_;
        tt::SysvScopedLock l(s->mtx);
        lsock = s->listen_fd;
        lport_be = s->listen_port_be;
    }

    std::vector<uint8_t> pkt = dp4_build_enum_req_pkt(lport_be, req_sd.guidApplication, pw_u16, flags);
    dp4_send_enum_udp(pkt);

    int64_t wait_ms = timeout ? (int64_t)std::min<DWORD>(timeout, 120) : 80;
    auto *found = new (std::nothrow) std::vector<DP4Obj::CachedSession>();
    if (!found) { if (use_temp_listener) close(lsock); return E_OUTOFMEMORY; }
    {
        std::vector<int> kept;
        dp4_collect_tcp_replies(lsock, wait_ms, nullptr, *found, use_temp_listener ? nullptr : &kept);
        if (use_temp_listener) close(lsock);
        std::vector<DP4Obj::CachedSession> cache_copy = *found;
        std::vector<int> drop_fds;
        {
            tt::SysvScopedLock l(s->mtx);
            s->enum_cache.swap(cache_copy);
            if (!use_temp_listener && !kept.empty()) {
                size_t total = 0;
                if (s->peer_fds.empty()) {
                    s->peer_fds.swap(kept);
                } else if (tt::checked_add(s->peer_fds.size(), kept.size(), &total) &&
                           tt::try_vec_grow(s->peer_fds, total)) {
                    for (int fd : kept) s->peer_fds.push_back(fd);
                    kept.clear();
                } else {
                    drop_fds.swap(kept);
                }
            }
        }
        for (int fd : drop_fds) if (fd >= 0) close(fd);
    }
    pkt.clear(); pkt.shrink_to_fit();
    pw_u16.clear(); pw_u16.shrink_to_fit();

    size_t name_cap = 0;
    for (const auto &cs : *found) {
        size_t sz = ansi ? (cs.name_a.size() + 1u)
                         : (cs.name_w.empty() ? sizeof(WCHAR) : cs.name_w.size() * sizeof(WCHAR));
        if (sz > name_cap) name_cap = sz;
    }
    BYTE *gname = name_cap ? (BYTE *)tt_heap_alloc(name_cap, false) : nullptr;
    if (name_cap && !gname) { delete found; return E_OUTOFMEMORY; }
    tt::UnwindUndo self_undo(s, [](void *p) { dp4_Release((DP4Obj *)p); });
    dp4_AddRef(s);
    tt::UnwindUndo found_undo(found, [](void *p) { delete static_cast<std::vector<DP4Obj::CachedSession> *>(p); });
    tt::UnwindUndo gname_undo(gname, [](void *p) { if (p) tt_heap_free(p); });
    bool stopped = false;
    for (auto &cs : *found) {
        DPSESSIONDESC2_ sd = cs.sd;
        if (ansi) {
            memcpy(gname, cs.name_a.c_str(), cs.name_a.size() + 1u);
            sd.lpszSessionNameA = (char *)gname;
        } else {
            if (!cs.name_w.empty()) memcpy(gname, cs.name_w.data(), cs.name_w.size() * sizeof(WCHAR));
            else memset(gname, 0, sizeof(WCHAR));
            sd.lpszSessionName = (WCHAR *)gname;
        }
        BOOL cont;
        { tt::AppCall app; cont = cb(&sd, &cb_timeout, 0, ctx); }
        if (!cont) { stopped = true; break; }
    }
    if (!stopped) { tt::AppCall app; cb(nullptr, &cb_timeout, 1 /* DPESC_TIMEDOUT */, ctx); }
    gname_undo.end();
    if (gname) tt_heap_free(gname);
    found_undo.end();
    delete found;
    self_undo.end();
    dp4_Release(s);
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
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
    }
    if (!pcaps || !tt_mem_writable(pcaps, sizeof(DPCAPS_))) return E_POINTER;
    DWORD sz = 0;
    if (!tt_probe_peek_copy(&sz, pcaps, sizeof(DWORD))) return E_POINTER;
    if (sz < sizeof(DPCAPS_)) return E_INVALIDARG;
    DPCAPS_ caps = {};
    caps.dwSize = sz;
    caps.dwFlags = 0x00010060u; /* DPCAPS_ASYNCSUPPORTED | DPCAPS_GUARANTEEDOPTIMIZED | DPCAPS_GUARANTEEDSUPPORTED */
    caps.dwMaxQueueSize = 0;
    caps.dwHundredBaud = 0;
    caps.dwLatency = 500;
    caps.dwMaxLocalPlayers = 65536;
    caps.dwHeaderLength = 20;
    caps.dwTimeout = 5000;
    if (flags & 1u /* DPGETCAPS_GUARANTEED */) {
        caps.dwMaxBufferSize = 1048547;
        caps.dwMaxPlayers = 64;
    } else {
        caps.dwMaxBufferSize = 65479;
        caps.dwMaxPlayers = 65536;
    }
    return tt_probe_poke_copy(pcaps, &caps, sizeof(caps)) ? DP_OK_ : E_POINTER;
}
static HRESULT WINAPI dp4_GetGroupData(DP4Obj *s, DWORD id, void *buf, DWORD *psz, DWORD)
{
    DWORD have = 0;
    if (!psz || !tt_mem_writable(psz, 4) || !tt_probe_peek_copy(&have, psz, sizeof(DWORD))) return E_POINTER;
    std::vector<BYTE> data;
    {
        tt::SysvScopedLock l(s->mtx);
        auto it = s->groups.find(id);
        if (it == s->groups.end()) return DPERR_INVALIDGROUP_;
        data = it->second.data;
    }
    DWORD need = (DWORD)data.size();
    if (!tt::com_poke_u32_ms(psz, need)) return E_POINTER;
    if (!buf || have < need) return DPERR_BUFFERTOOSMALL_;
    if (need > 0 && !tt_probe_poke_copy(buf, data.data(), need)) return E_POINTER;
    return DP_OK_;
}
static HRESULT dp4_get_name_impl(DP4Obj *s, DWORD id, void *buf, DWORD *psz, bool is_group, bool ansi)
{
    DWORD have = 0;
    if (!psz || !tt_mem_writable(psz, 4) || !tt_probe_peek_copy(&have, psz, sizeof(DWORD))) return DPERR_INVALIDPARAMS_;
    DPPlayer p;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        const auto &tbl = is_group ? s->groups : s->players;
        auto it = tbl.find(id);
        if (it == tbl.end()) return is_group ? DPERR_INVALIDGROUP_ : DPERR_INVALIDPLAYER_;
        p = it->second;
    }
    size_t sn = ansi ? (p.short_name.empty() ? 0 : p.short_name.size() + 1)
                     : (p.short_name_w.empty() ? 0 : p.short_name_w.size() * 2);
    size_t ln = ansi ? (p.long_name.empty() ? 0 : p.long_name.size() + 1)
                     : (p.long_name_w.empty() ? 0 : p.long_name_w.size() * 2);
    DWORD need = (DWORD)(sizeof(DPNAME_) + sn + ln);
    if (!tt::com_poke_u32_ms(psz, need)) return E_POINTER;
    if (!buf || have < need) return DPERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(buf, need)) return E_POINTER;
    BYTE *dst = (BYTE *)buf;
    DPNAME_ dn{};
    dn.dwSize = sizeof(DPNAME_);
    dn.dwFlags = 0;
    size_t off = sizeof(dn);
    if (ansi) {
        if (sn) { dn.lpszShortNameA = (char *)(dst + off); if (!tt_probe_poke_copy(dst + off, p.short_name.c_str(), sn)) return E_POINTER; off += sn; }
        if (ln) { dn.lpszLongNameA = (char *)(dst + off); if (!tt_probe_poke_copy(dst + off, p.long_name.c_str(), ln)) return E_POINTER; off += ln; }
    } else {
        if (sn) { dn.lpszShortName = (WCHAR *)(dst + off); if (!tt_probe_poke_copy(dst + off, p.short_name_w.data(), sn)) return E_POINTER; off += sn; }
        if (ln) { dn.lpszLongName = (WCHAR *)(dst + off); if (!tt_probe_poke_copy(dst + off, p.long_name_w.data(), ln)) return E_POINTER; off += ln; }
    }
    return tt_probe_poke_copy(dst, &dn, sizeof(dn)) ? DP_OK_ : E_POINTER;
}
static HRESULT WINAPI dp4_GetGroupName(DP4Obj *s, DWORD id, void *buf, DWORD *psz) { return dp4_get_name_impl(s, id, buf, psz, true, false); }
static HRESULT WINAPI dp4_GetMsgCount(DP4Obj *s, DWORD, DWORD *pc) { if (!pc || !tt_mem_writable(pc, 4)) return E_POINTER; DWORD n; { tt::ScopedLock l(s->mtx); n = (DWORD)s->inbox.size(); } return tt::com_poke_u32_ms(pc, n) ? DP_OK_ : E_POINTER; }
static HRESULT WINAPI dp4_GetPlayerAddr(DP4Obj *, DWORD, void *, DWORD *psz) { if (psz) (void)tt::com_poke_u32_ms(psz, 0u); return DP_OK_; }
static HRESULT WINAPI dp4_GetPlayerCaps(DP4Obj *s, DWORD, DPCAPS_ *c, DWORD f) { return dp4_GetCaps(s, c, f); }
static HRESULT WINAPI dp4_GetPlayerData(DP4Obj *s, DWORD id, void *buf, DWORD *psz, DWORD)
{
    DWORD have = 0;
    if (!psz || !tt_mem_writable(psz, 4) || !tt_probe_peek_copy(&have, psz, sizeof(DWORD))) return E_POINTER;
    std::vector<BYTE> data;
    {
        tt::SysvScopedLock l(s->mtx);
        auto it = s->players.find(id);
        if (it == s->players.end()) return DPERR_INVALIDPLAYER_;
        data = it->second.data;
    }
    DWORD need = (DWORD)data.size();
    if (!tt::com_poke_u32_ms(psz, need)) return E_POINTER;
    if (!buf || have < need) return DPERR_BUFFERTOOSMALL_;
    if (need > 0 && !tt_probe_poke_copy(buf, data.data(), need)) return E_POINTER;
    return DP_OK_;
}
static HRESULT WINAPI dp4_GetPlayerName(DP4Obj *s, DWORD id, void *buf, DWORD *psz) { return dp4_get_name_impl(s, id, buf, psz, false, false); }
static HRESULT WINAPI dp4_GetSessionDesc(DP4Obj *s, void *buf, DWORD *psz)
{
    DWORD have = 0;
    if (!psz || !tt_mem_writable(psz, 4) || !tt_probe_peek_copy(&have, psz, sizeof(DWORD))) return E_POINTER;
    std::vector<BYTE> sd;
    {
        tt::SysvScopedLock l(s->mtx);
        sd = s->session_desc;
    }
    if (sd.empty()) return tt::com_poke_u32_ms(psz, 0u) ? DPERR_UNINITIALIZED_ : E_POINTER;
    DWORD need = (DWORD)sd.size();
    if (!tt::com_poke_u32_ms(psz, need)) return E_POINTER;
    if (!buf || have < need) return DPERR_BUFFERTOOSMALL_;
    return tt_probe_poke_copy(buf, sd.data(), need) ? DP_OK_ : E_POINTER;
}
static HRESULT WINAPI dp4_Initialize(DP4Obj *s, const GUID *guid)
{
    GUID sp = DPSPGUID_TCPIP_;
    if (guid) (void)tt_probe_read_guid(guid, &sp);
    {
        tt::SysvScopedLock l(s->mtx);
        if (s->initialized) return DPERR_ALREADYINITIALIZED_;
        s->sp_guid = sp;
        s->initialized = true;
    }
    if (tt_guid_eq(sp, DPSPGUID_TCPIP_)) {
        auto wsa_startup = (int (WINAPI *)(WORD, void *))DPLAY_BUILTIN("ws2_32", "WSAStartup");
        if (wsa_startup) {
            alignas(8) BYTE wsadata[512] = {};
            if (wsa_startup(0x0002, wsadata) == 0) {
                tt::SysvScopedLock l(s->mtx);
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
        int pr = tt_poll_fd_eintr(fd, POLLOUT, rem > INT_MAX ? INT_MAX : (int)rem);
        if (pr <= 0) return false;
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
            int pr = tt_poll_fd_eintr(fd, POLLIN, rem > INT_MAX ? INT_MAX : (int)rem);
            if (pr <= 0) return false;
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
    if (total < sizeof(DP_SpHeader_) || total > 0xFFFFFu) return false;
    if (total > out.capacity() && !tt::try_alloc_probe(total)) return false;
    out.resize(total);
    memcpy(out.data(), hdr_buf, got);
    if (total > got && !read_into(out.data() + got, total - got)) return false;
    return true;
}

static int dp4_poll_wait(int fd, short events, int timeout_ms)
{
    return tt_poll_fd_eintr(fd, events, timeout_ms);
}

static bool dp4_send_host(DP4Obj *s, const void *buf, size_t len)
{
    tt::SysvScopedLock sl(s->send_mtx);
    if (s->host_fd < 0) return false;
    return dp4_send_all(s->host_fd, buf, len, 1000);
}

static void dp4_send_udp_to(DP4Obj *s, uint32_t addr_be, uint16_t port_be, const void *buf, size_t len)
{
    if (!port_be) return;
    int fd = -1;
    bool owned = false;
    {
        tt::SysvScopedLock l(s->mtx);
        fd = s->udp_fd;
    }
    if (fd < 0) {
        fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return;
        owned = true;
    }
    struct sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = addr_be ? addr_be : htonl(INADDR_LOOPBACK);
    dst.sin_port = port_be;
    for (;;) {
        ssize_t r = sendto(fd, buf, len, 0, (struct sockaddr *)&dst, sizeof(dst));
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    if (owned) close(fd);
}

#pragma pack(push, 1)
struct DP_SuperEnumReply_ {
    DP_MsgHeader_ header;
    uint32_t playerCount;
    uint32_t groupCount;
    uint32_t packedOffset;
    uint32_t shortcutCount;
    uint32_t descriptionOffset;
    uint32_t nameOffset;
    uint32_t passwordOffset;
};
struct DP_SuperPackedPlayer_ {
    uint32_t size;
    uint32_t flags;
    uint32_t id;
    uint32_t infoMask;
    uint32_t versionOrSystemPlayerId;
};
struct DP_CreatePlayerWire_ {
    DP_MsgHeader_ header;
    uint32_t toId;
    uint32_t playerId;
    uint32_t groupId;
    uint32_t createOffset;
    uint32_t passwordOffset;
    DP_PackedPlayer_ playerInfo;
};
struct DP_AddForwardAckWire_ {
    DP_SpHeader_ sp;
    DP_MsgHeader_ header;
    uint32_t playerId;
};
struct DP_PingWire_ {
    DP_MsgHeader_ header;
    uint32_t fromId;
    uint32_t tickCount;
};
struct DP_GroupDataChangedWire_ {
    DP_MsgHeader_ header;
    uint32_t toId;
    uint32_t groupId;
    uint32_t dataSize;
    uint32_t dataOffset;
};
struct DP_GameMsgWire_ {
    uint32_t fromId;
    uint32_t toId;
};
#pragma pack(pop)

static bool dp4_read_var_len(const uint8_t *base, size_t len, size_t &off, uint32_t code, uint32_t *out)
{
    *out = 0;
    if (code == 0) return true;
    if (code == 1) {
        if (off + 1 > len) return false;
        *out = base[off];
        off += 1;
        return true;
    }
    if (code == 2) {
        if (off + 2 > len) return false;
        uint16_t v = 0;
        memcpy(&v, base + off, 2);
        *out = v;
        off += 2;
        return true;
    }
    if (off + 4 > len) return false;
    uint32_t v = 0;
    memcpy(&v, base + off, 4);
    *out = v;
    off += 4;
    return true;
}

static bool dp4_read_u16_nul(const uint8_t *base, size_t len, size_t &off, std::string &out_a, std::vector<WCHAR> &out_w)
{
    out_a.clear();
    out_w.clear();
    while (off + 2 <= len) {
        WCHAR c = 0;
        memcpy(&c, base + off, 2);
        off += 2;
        if (!c) {
            if (!out_w.empty()) {
                if (!tt::try_vec_grow(out_w, out_w.size() + 1u)) return false;
                out_w.push_back(0);
            }
            return true;
        }
        if (!tt::try_vec_grow(out_w, out_w.size() + 1u) || !tt::try_str_reserve(out_a, out_a.size() + 1u))
            return false;
        out_w.push_back(c);
        out_a.push_back(c < 0x80 ? (char)c : '?');
    }
    return false;
}

static void dp4_parse_super_enum_players(DP4Obj *s, const uint8_t *payload, size_t len)
{
    if (len < sizeof(DP_SuperEnumReply_)) return;
    DP_SuperEnumReply_ hdr{};
    memcpy(&hdr, payload, sizeof(hdr));
    if (hdr.packedOffset > len) return;
    size_t off = hdr.packedOffset;

    auto parse_entry = [&](bool is_group, DPPlayer &dst) -> bool {
        if (off + sizeof(DP_SuperPackedPlayer_) > len) return false;
        DP_SuperPackedPlayer_ sp{};
        memcpy(&sp, payload + off, sizeof(sp));
        off += sizeof(sp);
        dst.id = sp.id;
        dst.is_local = false;
        dst.is_sysplayer = (sp.flags & 0x1u /* DPLAYI_PLAYER_SYSPLAYER */) != 0;
        dst.flags = 0x10u /* DPENUMPLAYERS_REMOTE */;
        if (sp.infoMask & 0x1u) {
            if (!dp4_read_u16_nul(payload, len, off, dst.short_name, dst.short_name_w)) return false;
        }
        if (sp.infoMask & 0x2u) {
            if (!dp4_read_u16_nul(payload, len, off, dst.long_name, dst.long_name_w)) return false;
        }
        uint32_t pd_len = 0;
        if (!dp4_read_var_len(payload, len, off, (sp.infoMask >> 4) & 3u, &pd_len)) return false;
        if (pd_len > len - off) return false;
        if (pd_len > 0) {
            if (!tt::try_vec_grow(dst.data, pd_len)) return false;
            dst.data.assign(payload + off, payload + off + pd_len);
            off += pd_len;
        }
        uint32_t sp_len = 0;
        if (!dp4_read_var_len(payload, len, off, (sp.infoMask >> 2) & 3u, &sp_len)) return false;
        if (sp_len > len - off) return false;
        if (sp_len >= sizeof(DP_SpData_)) {
            DP_SpData_ spd{};
            memcpy(&spd, payload + off, sizeof(spd));
            dst.tcp_addr_be = spd.tcpAddr.sin_addr;
            dst.tcp_port_be = spd.tcpAddr.sin_port;
            dst.udp_addr_be = spd.udpAddr.sin_addr;
            dst.udp_port_be = spd.udpAddr.sin_port;
        }
        off += sp_len;
        if (is_group) {
            uint32_t pcnt = 0;
            if (!dp4_read_var_len(payload, len, off, (sp.infoMask >> 6) & 3u, &pcnt)) return false;
            if ((uint64_t)pcnt * 4ull > (uint64_t)(len - off)) return false;
            if (pcnt > 0 && !tt::try_vec_grow(dst.members, pcnt)) return false;
            for (uint32_t k = 0; k < pcnt; k++) {
                uint32_t mid = 0;
                memcpy(&mid, payload + off, 4);
                off += 4;
                dst.members.push_back(mid);
            }
            uint32_t scnt = 0;
            if (!dp4_read_var_len(payload, len, off, (sp.infoMask >> 8) & 3u, &scnt)) return false;
            if ((uint64_t)scnt * 4ull > (uint64_t)(len - off)) return false;
            off += (size_t)scnt * 4u;
        }
        return true;
    };

    std::map<DWORD, DPPlayer> new_players;
    std::map<DWORD, DPPlayer> new_groups;
    DWORD new_cur_players = 0;
    uint16_t found_udp_port = 0;
    for (uint32_t i = 0; i < hdr.playerCount; i++) {
        DPPlayer p;
        if (!parse_entry(false, p)) break;
        if (p.udp_port_be && !found_udp_port) found_udp_port = p.udp_port_be;
        if (!p.is_sysplayer) new_cur_players++;
        new_players[p.id] = std::move(p);
    }
    for (uint32_t i = 0; i < hdr.groupCount; i++) {
        DPPlayer g;
        if (!parse_entry(true, g)) break;
        new_groups[g.id] = std::move(g);
    }
    {
        tt::SysvScopedLock l(s->mtx);
        s->players.swap(new_players);
        s->groups.swap(new_groups);
        s->cur_players = new_cur_players;
        if (found_udp_port && !s->host_udp_port_be) s->host_udp_port_be = found_udp_port;
    }
}

static void dp4_deliver_game_msg(DP4Obj *s, DWORD from_id, DWORD to_id, const uint8_t *data, size_t data_len)
{
    std::vector<HANDLE> evs;
    std::vector<DP4Obj::Msg> staged;
    {
        tt::SysvScopedLock l(s->mtx);
        bool oom = false;
        if (to_id == 0 /* DPID_ALLPLAYERS */) {
            for (const auto &kv : s->players) {
                if (!kv.second.is_local || kv.second.is_sysplayer) continue;
                DP4Obj::Msg m{};
                m.kind = DP4Obj::MsgKind::Raw;
                m.from = from_id;
                m.to = kv.first;
                if (data_len > 0) {
                    if (!tt::try_vec_grow(m.body, data_len)) { oom = true; break; }
                    m.body.assign(data, data + data_len);
                }
                if (!tt::try_vec_grow(staged, staged.size() + 1u) ||
                    (kv.second.event && !tt::try_vec_grow(evs, evs.size() + 1u))) {
                    oom = true;
                    break;
                }
                staged.push_back(std::move(m));
                if (kv.second.event) evs.push_back(kv.second.event);
            }
        } else {
            auto it = s->players.find(to_id);
            if (it != s->players.end() && it->second.is_local && !it->second.is_sysplayer) {
                DP4Obj::Msg m{};
                m.kind = DP4Obj::MsgKind::Raw;
                m.from = from_id;
                m.to = to_id;
                if (data_len > 0) {
                    if (!tt::try_vec_grow(m.body, data_len)) oom = true;
                    else m.body.assign(data, data + data_len);
                }
                if (!oom && (!tt::try_vec_grow(staged, staged.size() + 1u) ||
                             (it->second.event && !tt::try_vec_grow(evs, evs.size() + 1u))))
                    oom = true;
                if (!oom) {
                    staged.push_back(std::move(m));
                    if (it->second.event) evs.push_back(it->second.event);
                }
            }
        }
        if (oom || (!staged.empty() && !tt::try_deque_push_n_ok(s->inbox, staged.size()))) {
            evs.clear();
        } else {
            for (auto &m : staged) s->inbox.push_back(std::move(m));
            staged.clear();
        }
    }
    dp4_signal_events(evs);
}

static void dp4_handle_tcp_frame(DP4Obj *s, const std::vector<uint8_t> &frame)
{
    if (frame.size() < sizeof(DP_SpHeader_) + 8) return;
    const uint8_t *payload = frame.data() + sizeof(DP_SpHeader_);
    size_t plen = frame.size() - sizeof(DP_SpHeader_);
    DP_MsgHeader_ mh{};
    memcpy(&mh, payload, sizeof(mh));
    if (mh.magic != 0x79616c70u) {
        DP_GameMsgWire_ gm{};
        memcpy(&gm, payload, sizeof(gm));
        dp4_deliver_game_msg(s, gm.fromId, gm.toId, payload + sizeof(gm), plen - sizeof(gm));
        return;
    }
    if (mh.command == 7 && plen >= sizeof(DP_ReqPlayerReply_)) {
        DP_ReqPlayerReply_ rep{};
        memcpy(&rep, payload, sizeof(rep));
        pthread_mutex_lock(&s->id_mtx);
        s->id_reply_id = rep.id;
        s->id_reply_hr = rep.result;
        s->id_reply_ready = true;
        pthread_cond_broadcast(&s->id_cv);
        pthread_mutex_unlock(&s->id_mtx);
        return;
    }
    if (mh.command == 46 /* ADDFORWARD */ && plen >= sizeof(DP_AddForwardReq_)) {
        DP_AddForwardReq_ af{};
        memcpy(&af, payload, sizeof(af));
        uint16_t lport_be = 0;
        {
            tt::SysvScopedLock l(s->mtx);
            lport_be = s->listen_port_be;
        }
        DP_AddForwardAckWire_ ack{};
        ack.sp.mixed = 0xfab00000u + (uint32_t)sizeof(ack);
        ack.sp.addr.sin_family = AF_INET;
        ack.sp.addr.sin_port = lport_be;
        ack.header.magic = 0x79616c70u;
        ack.header.command = 47;
        ack.header.version = 14;
        ack.playerId = af.playerId;
        dp4_send_host(s, &ack, sizeof(ack));
        return;
    }
    if (mh.command == 8 /* CREATEPLAYER */ && plen >= sizeof(DP_CreatePlayerWire_)) {
        DP_CreatePlayerWire_ cp{};
        memcpy(&cp, payload, sizeof(cp));
        size_t off = sizeof(DP_CreatePlayerWire_);
        DPPlayer p;
        p.id = cp.playerId;
        p.is_local = false;
        p.is_sysplayer = (cp.playerInfo.flags & 0x1u) != 0;
        p.flags = 0x10u /* DPENUMPLAYERS_REMOTE */;
        auto read_wstr_bytes = [&](size_t bytes, std::string &oa, std::vector<WCHAR> &ow) {
            if (bytes == 0 || bytes > plen - off) return;
            size_t chars = bytes / 2;
            for (size_t i = 0; i < chars; i++) {
                WCHAR c = 0;
                memcpy(&c, payload + off + i * 2, 2);
                if (!c) break;
                ow.push_back(c);
                oa.push_back(c < 0x80 ? (char)c : '?');
            }
            if (!ow.empty()) ow.push_back(0);
            off += bytes;
        };
        read_wstr_bytes(cp.playerInfo.shortNameLength, p.short_name, p.short_name_w);
        read_wstr_bytes(cp.playerInfo.longNameLength, p.long_name, p.long_name_w);
        if (cp.playerInfo.spDataSize >= sizeof(DP_SpData_) && cp.playerInfo.spDataSize <= plen - off) {
            DP_SpData_ spd{};
            memcpy(&spd, payload + off, sizeof(spd));
            p.tcp_addr_be = spd.tcpAddr.sin_addr;
            p.tcp_port_be = spd.tcpAddr.sin_port;
            p.udp_addr_be = spd.udpAddr.sin_addr;
            p.udp_port_be = spd.udpAddr.sin_port;
        }
        if (cp.playerInfo.spDataSize <= plen - off) off += cp.playerInfo.spDataSize;
        if (cp.playerInfo.playerDataSize > 0 && cp.playerInfo.playerDataSize <= plen - off) {
            p.data.assign(payload + off, payload + off + cp.playerInfo.playerDataSize);
            off += cp.playerInfo.playerDataSize;
        }
        std::vector<HANDLE> evs;
        std::vector<DP4Obj::Msg> staged;
        {
            tt::SysvScopedLock l(s->mtx);
            DWORD curp = s->cur_players + 1;
            bool oom = false;
            for (const auto &kv : s->players) {
                if (!kv.second.is_local || kv.second.is_sysplayer) continue;
                DP4Obj::Msg m{};
                m.kind = DP4Obj::MsgKind::CreatePlayerOrGroup;
                m.from = 0 /* DPID_SYSMSG */;
                m.to = kv.first;
                m.player_type = 1 /* DPPLAYERTYPE_PLAYER */;
                m.target_id = p.id;
                m.cur_players = curp;
                m.flags = 0; /* remote player create notification has dwFlags == 0 */
                if (!tt::try_vec_grow(m.body, p.data.size()) ||
                    !tt::try_str_reserve(m.short_a, p.short_name.size()) ||
                    !tt::try_str_reserve(m.long_a, p.long_name.size()) ||
                    !tt::try_vec_grow(m.short_w, p.short_name_w.size()) ||
                    !tt::try_vec_grow(m.long_w, p.long_name_w.size()) ||
                    !tt::try_vec_grow(staged, staged.size() + 1u) ||
                    (kv.second.event && !tt::try_vec_grow(evs, evs.size() + 1u))) {
                    oom = true;
                    break;
                }
                m.body.assign(p.data.begin(), p.data.end());
                m.short_a = p.short_name;
                m.long_a = p.long_name;
                m.short_w.assign(p.short_name_w.begin(), p.short_name_w.end());
                m.long_w.assign(p.long_name_w.begin(), p.long_name_w.end());
                staged.push_back(std::move(m));
                if (kv.second.event) evs.push_back(kv.second.event);
            }
            auto pit = s->players.find(p.id);
            size_t dq_b = 0, need_b = 0;
            size_t map_b = (pit == s->players.end()) ? (sizeof(decltype(s->players)::value_type) + sizeof(void *) * 4u + 64u) : 0u;
            if (oom ||
                !tt::deque_push_probe_bytes(s->inbox, staged.size(), &dq_b) ||
                __builtin_add_overflow(dq_b, map_b, &need_b) ||
                (need_b && !tt::try_alloc_probe(need_b))) {
                evs.clear();
            } else {
                s->cur_players = curp;
                for (auto &m : staged) s->inbox.push_back(std::move(m));
                staged.clear();
                if (pit != s->players.end()) pit->second = std::move(p);
                else s->players.emplace(p.id, std::move(p));
            }
        }
        dp4_signal_events(evs);
        return;
    }
    if (mh.command == 17 /* GROUPDATACHANGED */ && plen >= sizeof(DP_GroupDataChangedWire_)) {
        DP_GroupDataChangedWire_ gd{};
        memcpy(&gd, payload, sizeof(gd));
        std::vector<BYTE> ndata;
        if (gd.dataOffset <= plen && gd.dataSize <= plen - gd.dataOffset && gd.dataSize > 0)
            ndata.assign(payload + gd.dataOffset, payload + gd.dataOffset + gd.dataSize);
        std::vector<HANDLE> evs;
        std::vector<DP4Obj::Msg> staged;
        {
            tt::SysvScopedLock l(s->mtx);
            auto git = s->groups.find(gd.groupId);
            bool oom = false;
            if (git != s->groups.end() && !ndata.empty() && !tt::try_vec_grow(git->second.data, ndata.size()))
                oom = true;
            for (const auto &kv : s->players) {
                if (oom) break;
                if (!kv.second.is_local || kv.second.is_sysplayer) continue;
                DP4Obj::Msg m{};
                m.kind = DP4Obj::MsgKind::SetPlayerOrGroupData;
                m.from = 0 /* DPID_SYSMSG */;
                m.to = kv.first;
                m.player_type = 0 /* DPPLAYERTYPE_GROUP */;
                m.target_id = gd.groupId;
                if (!tt::try_vec_grow(m.body, ndata.size()) ||
                    !tt::try_vec_grow(staged, staged.size() + 1u) ||
                    (kv.second.event && !tt::try_vec_grow(evs, evs.size() + 1u))) {
                    oom = true;
                    break;
                }
                m.body.assign(ndata.begin(), ndata.end());
                staged.push_back(std::move(m));
                if (kv.second.event) evs.push_back(kv.second.event);
            }
            if (oom || (!staged.empty() && !tt::try_deque_push_n_ok(s->inbox, staged.size()))) {
                evs.clear();
            } else {
                if (git != s->groups.end()) git->second.data.assign(ndata.begin(), ndata.end());
                for (auto &m : staged) s->inbox.push_back(std::move(m));
                staged.clear();
            }
        }
        dp4_signal_events(evs);
        return;
    }
}

static void dp4_handle_udp_dgram(DP4Obj *s, const uint8_t *buf, size_t len)
{
    if (len >= sizeof(DP_SpHeader_) + sizeof(DP_PingWire_)) {
        DP_SpHeader_ sp{};
        memcpy(&sp, buf, sizeof(sp));
        if ((sp.mixed & 0xFFF00000u) == 0xFAB00000u) {
            DP_PingWire_ ping{};
            memcpy(&ping, buf + sizeof(DP_SpHeader_), sizeof(ping));
            if (ping.header.magic == 0x79616c70u && ping.header.command == 22 /* PING */) {
                uint32_t dst_addr = 0;
                uint16_t dst_port = 0;
                uint16_t lport_be = 0;
                DWORD sys_id = 0;
                {
                    tt::SysvScopedLock l(s->mtx);
                    lport_be = s->listen_port_be;
                    sys_id = s->sys_player_id;
                    auto pit = s->players.find(ping.fromId);
                    if (pit != s->players.end() && pit->second.udp_port_be) {
                        dst_addr = pit->second.udp_addr_be;
                        dst_port = pit->second.udp_port_be;
                    } else {
                        dst_port = s->host_udp_port_be;
                    }
                }
                #pragma pack(push, 1)
                struct { DP_SpHeader_ sp; DP_PingWire_ ping; } rep{};
                #pragma pack(pop)
                rep.sp.mixed = 0xfab00000u + (uint32_t)sizeof(rep);
                rep.sp.addr.sin_family = AF_INET;
                rep.sp.addr.sin_port = lport_be;
                rep.ping.header.magic = 0x79616c70u;
                rep.ping.header.command = 23 /* PINGREPLY */;
                rep.ping.header.version = 14;
                rep.ping.fromId = sys_id;
                rep.ping.tickCount = ping.tickCount;
                dp4_send_udp_to(s, dst_addr, dst_port, &rep, sizeof(rep));
                return;
            }
        }
    }
    if (len >= sizeof(DP_GameMsgWire_)) {
        DP_GameMsgWire_ gm{};
        memcpy(&gm, buf, sizeof(gm));
        dp4_deliver_game_msg(s, gm.fromId, gm.toId, buf + sizeof(gm), len - sizeof(gm));
    }
}

static void *dp4_recv_worker(void *vp)
{
    DP4Obj *s = static_cast<DP4Obj *>(vp);
    std::vector<int> peers;
    int wake_fd = s->wake_pipe[0];
    int listen_fd = -1, udp_fd = -1;
    {
        tt::SysvScopedLock l(s->mtx);
        listen_fd = s->listen_fd;
        udp_fd = s->udp_fd;
        peers.swap(s->peer_fds);
    }
    std::unique_ptr<uint8_t[]> dbuf(udp_fd >= 0 ? new (std::nothrow) uint8_t[65536] : nullptr);
    if (!dbuf) udp_fd = -1;
    while (!s->recv_stop.load(std::memory_order_acquire) &&
           !__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) {
        std::vector<struct pollfd> pfds;
        if (wake_fd >= 0) pfds.push_back({ wake_fd, POLLIN, 0 });
        if (listen_fd >= 0) pfds.push_back({ listen_fd, POLLIN, 0 });
        if (udp_fd >= 0) pfds.push_back({ udp_fd, POLLIN, 0 });
        size_t peer_base = pfds.size();
        for (int fd : peers) pfds.push_back({ fd, POLLIN, 0 });

        int pr = tt_poll_eintr(pfds.data(), (nfds_t)pfds.size(), 50);
        if (pr < 0) break;
        if (pr == 0) continue;

        size_t idx = 0;
        if (wake_fd >= 0) {
            if (pfds[idx].revents & POLLIN) {
                char tmp[64];
                for (;;) {
                    ssize_t r = read(wake_fd, tmp, sizeof(tmp));
                    if (r > 0 || (r < 0 && errno == EINTR)) continue;
                    break;
                }
            }
            idx++;
        }
        if (listen_fd >= 0) {
            if (pfds[idx].revents & POLLIN) {
                for (;;) {
                    int nfd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
                    if (nfd < 0) { if (errno == EINTR) continue; break; }
                    peers.push_back(nfd);
                }
            }
            idx++;
        }
        if (udp_fd >= 0) {
            if (pfds[idx].revents & POLLIN) {
                for (;;) {
                    ssize_t n = recvfrom(udp_fd, dbuf.get(), 65536, 0, nullptr, nullptr);
                    if (n < 0) { if (errno == EINTR) continue; break; }
                    dp4_handle_udp_dgram(s, dbuf.get(), (size_t)n);
                }
            }
            idx++;
        }
        size_t polled_peers = std::min(peers.size(), pfds.size() - peer_base);
        size_t out_pi = 0;
        for (size_t pi = 0; pi < polled_peers; pi++) {
            if (pfds[peer_base + pi].revents & (POLLIN | POLLHUP | POLLERR)) {
                std::vector<uint8_t> frame;
                if (!dp4_recv_framed(peers[pi], frame, 500)) {
                    close(peers[pi]);
                    continue;
                }
                dp4_handle_tcp_frame(s, frame);
            }
            peers[out_pi++] = peers[pi];
        }
        for (size_t pi = polled_peers; pi < peers.size(); pi++)
            peers[out_pi++] = peers[pi];
        peers.resize(out_pi);
    }
    for (int fd : peers) if (fd >= 0) close(fd);
    {
        tt::PlainLock rl(s->recv_mtx);
        s->recv_worker_alive = false;
        s->recv_active.store(false, std::memory_order_release);
        pthread_cond_broadcast(&s->recv_cv);
    }
    s->drop_life_ref();
    return nullptr;
}

static bool dp4_recv_from_peers_or_accept(int listen_fd, std::vector<int> &peers, std::vector<uint8_t> &out, int timeout_ms)
{
    int64_t end_ms = dp_now_ms() + timeout_ms;
    while (dp_now_ms() < end_ms) {
        int64_t rem = end_ms - dp_now_ms();
        if (rem <= 0) break;
        std::vector<struct pollfd> pfds;
        if (listen_fd >= 0) pfds.push_back({ listen_fd, POLLIN, 0 });
        size_t base = pfds.size();
        for (int fd : peers) pfds.push_back({ fd, POLLIN, 0 });
        int pr = tt_poll_eintr(pfds.data(), (nfds_t)pfds.size(), (int)std::min<int64_t>(rem, 100));
        if (pr < 0) break;
        if (pr == 0) continue;
        if (listen_fd >= 0 && (pfds[0].revents & POLLIN)) {
            int nfd;
            do { nfd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK); } while (nfd < 0 && errno == EINTR);
            if (nfd >= 0) peers.push_back(nfd);
            continue;
        }
        for (size_t i = base; i < pfds.size(); i++) {
            size_t pi = i - base;
            if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                if (dp4_recv_framed(peers[pi], out, (int)std::max<int64_t>(rem, 200))) return true;
                close(peers[pi]);
                peers[pi] = peers.back();
                peers.pop_back();
                break;
            }
        }
    }
    return false;
}

static HRESULT dp4_wire_create_player(DP4Obj *s, DPPlayer &p, DWORD *out_id)
{
    uint16_t lport_be = 0, uport_be = 0;
    DWORD sys_id = 0;
    {
        tt::SysvScopedLock l(s->mtx);
        lport_be = s->listen_port_be;
        uport_be = s->udp_port_be;
        sys_id = s->sys_player_id;
    }
    {
        pthread_mutex_lock(&s->id_mtx);
        s->id_reply_ready = false;
        pthread_mutex_unlock(&s->id_mtx);
    }
    /* Step 1: REQUESTPLAYERID (cmd 5) */
    #pragma pack(push, 1)
    struct { DP_SpHeader_ sp; DP_ReqPlayerId_ req; } id_pkt{};
    #pragma pack(pop)
    id_pkt.sp.mixed = 0xfab00000u + (uint32_t)sizeof(id_pkt);
    id_pkt.sp.addr.sin_family = AF_INET;
    id_pkt.sp.addr.sin_port = lport_be;
    id_pkt.req.header.magic = 0x79616c70u;
    id_pkt.req.header.command = 5;
    id_pkt.req.header.version = 14;
    id_pkt.req.flags = p.flags;
    if (!dp4_send_host(s, &id_pkt, sizeof(id_pkt))) return E_FAIL;

    /* Step 2: wait for REQUESTPLAYERREPLY (cmd 7) from recv_worker */
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t deadline_ns = (int64_t)(ts.tv_sec + 2) * 1000000000LL + (int64_t)ts.tv_nsec;
    DWORD got_id = 0;
    HRESULT got_hr = E_FAIL;
    bool ok = false;
    {
        tt::SysvScopedLock l(s->id_mtx);
        while (!s->id_reply_ready && !tt_process_only_exiter()) {
            if (!tt_cond_wait_look(&s->id_cv, &s->id_mtx, deadline_ns)) break;
        }
        ok = s->id_reply_ready;
        if (ok) { got_id = s->id_reply_id; got_hr = s->id_reply_hr; s->id_reply_ready = false; }
    }
    if (!ok) return E_FAIL;
    if (got_hr != DP_OK_) return got_hr;

    /* Step 3: send CREATEPLAYER (cmd 8) */
    size_t short_bytes = p.short_name_w.empty() ? 0 : p.short_name_w.size() * sizeof(WCHAR);
    size_t long_bytes = p.long_name_w.empty() ? 0 : p.long_name_w.size() * sizeof(WCHAR);
    size_t data_bytes = p.data.size();
    size_t total = sizeof(DP_SpHeader_) + sizeof(DP_CreatePlayerWire_) + short_bytes + long_bytes +
                   sizeof(DP_SpData_) + data_bytes + 6u;
    if (total > 0xFFFFFu) return E_INVALIDARG;
    std::vector<uint8_t> pkt(total, 0);
    DP_SpHeader_ sp{};
    sp.mixed = 0xfab00000u + (uint32_t)total;
    sp.addr.sin_family = AF_INET;
    sp.addr.sin_port = lport_be;
    DP_CreatePlayerWire_ cp{};
    cp.header.magic = 0x79616c70u;
    cp.header.command = 8;
    cp.header.version = 14;
    cp.playerId = got_id;
    cp.createOffset = 28;
    cp.playerInfo.size = (uint32_t)(sizeof(DP_PackedPlayer_) + short_bytes + long_bytes + sizeof(DP_SpData_) + data_bytes);
    cp.playerInfo.flags = p.flags;
    cp.playerInfo.id = got_id;
    cp.playerInfo.shortNameLength = (uint32_t)short_bytes;
    cp.playerInfo.longNameLength = (uint32_t)long_bytes;
    cp.playerInfo.spDataSize = (uint32_t)sizeof(DP_SpData_);
    cp.playerInfo.playerDataSize = (uint32_t)data_bytes;
    cp.playerInfo.systemPlayerId = sys_id;
    cp.playerInfo.fixedSize = (uint32_t)sizeof(DP_PackedPlayer_);
    cp.playerInfo.playerVersion = 14;
    DP_SpData_ spd{};
    spd.tcpAddr.sin_family = AF_INET;
    spd.tcpAddr.sin_port = lport_be;
    spd.udpAddr.sin_family = AF_INET;
    spd.udpAddr.sin_port = uport_be;

    size_t off = 0;
    memcpy(pkt.data() + off, &sp, sizeof(sp)); off += sizeof(sp);
    memcpy(pkt.data() + off, &cp, sizeof(cp)); off += sizeof(cp);
    if (short_bytes) { memcpy(pkt.data() + off, p.short_name_w.data(), short_bytes); off += short_bytes; }
    if (long_bytes)  { memcpy(pkt.data() + off, p.long_name_w.data(), long_bytes);   off += long_bytes; }
    memcpy(pkt.data() + off, &spd, sizeof(spd)); off += sizeof(spd);
    if (data_bytes)  { memcpy(pkt.data() + off, p.data.data(), data_bytes); off += data_bytes; }
    if (!dp4_send_host(s, pkt.data(), pkt.size())) return E_FAIL;
    *out_id = got_id;
    return DP_OK_;
}

static HRESULT dp4_open_join_wire(DP4Obj *s, const DP4Obj::CachedSession &cs, const std::vector<uint16_t> &pw_u16)
{
    if (!dp4_ensure_sp_sockets(s)) return E_FAIL;
    s->stop_recv_thread();
    int lsock = -1;
    uint16_t lport_be = 0, uport_be = 0;
    std::vector<int> peers;
    {
        tt::SysvScopedLock l(s->mtx);
        lsock = s->listen_fd;
        lport_be = s->listen_port_be;
        uport_be = s->udp_port_be;
        peers.swap(s->peer_fds);
    }

    int csock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (csock < 0) {
        std::vector<int> drop_fds;
        {
            tt::SysvScopedLock l(s->mtx);
            size_t total = 0;
            if (s->peer_fds.empty()) {
                s->peer_fds.swap(peers);
            } else if (tt::checked_add(s->peer_fds.size(), peers.size(), &total) &&
                       tt::try_vec_grow(s->peer_fds, total)) {
                for (int fd : peers) s->peer_fds.push_back(fd);
                peers.clear();
            } else {
                drop_fds.swap(peers);
            }
        }
        for (int fd : drop_fds) if (fd >= 0) close(fd);
        return E_FAIL;
    }
    auto fail_cleanup = [&](HRESULT hr) -> HRESULT {
        close(csock);
        for (int fd : peers) if (fd >= 0) close(fd);
        return hr;
    };
    struct sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = cs.host_port;
    dst.sin_addr.s_addr = cs.host_addr ? cs.host_addr : htonl(INADDR_LOOPBACK);
    int cr = connect(csock, (struct sockaddr *)&dst, sizeof(dst));
    if (cr < 0 && errno != EINPROGRESS && errno != EINTR) return fail_cleanup(DPERR_NOSESSIONS_);
    if (cr < 0) {
        if (dp4_poll_wait(csock, POLLOUT, 1000) <= 0) return fail_cleanup(DPERR_NOSESSIONS_);
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(csock, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0)
            return fail_cleanup(DPERR_NOSESSIONS_);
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
    id_pkt.sp.addr.sin_port = lport_be;
    id_pkt.req.header.magic = 0x79616c70u;
    id_pkt.req.header.command = 5;
    id_pkt.req.header.version = 14;
    id_pkt.req.flags = 0x9u;
    if (!dp4_send_all(csock, &id_pkt, sizeof(id_pkt), 1000)) return fail_cleanup(E_FAIL);

    /* Step 2: read REQUESTPLAYERREPLY (cmd 7) on existing peer or freshly accepted connection */
    std::vector<uint8_t> reply;
    if (!dp4_recv_from_peers_or_accept(lsock, peers, reply, 1500)) return fail_cleanup(E_FAIL);
    if (reply.size() < sizeof(DP_SpHeader_) + sizeof(DP_ReqPlayerReply_)) return fail_cleanup(E_FAIL);
    DP_ReqPlayerReply_ id_rep{};
    memcpy(&id_rep, reply.data() + sizeof(DP_SpHeader_), sizeof(id_rep));
    if (id_rep.header.magic != 0x79616c70u || id_rep.header.command != 7) return fail_cleanup(E_FAIL);
    if (id_rep.result != DP_OK_) return fail_cleanup(id_rep.result);

    /* Step 3: ADDFORWARDREQUEST (cmd 19) */
    size_t pw_bytes = pw_u16.size() * sizeof(uint16_t);
    size_t af_total = sizeof(DP_SpHeader_) + sizeof(DP_AddForwardReq_) + pw_bytes + sizeof(uint32_t);
    std::vector<uint8_t> af_pkt(af_total, 0);
    DP_SpHeader_ af_sp{};
    af_sp.mixed = 0xfab00000u + (uint32_t)af_total;
    af_sp.addr.sin_family = AF_INET;
    af_sp.addr.sin_port = lport_be;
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
    af.spData.tcpAddr.sin_port = lport_be;
    af.spData.udpAddr.sin_family = AF_INET;
    af.spData.udpAddr.sin_port = uport_be;
    memcpy(af_pkt.data(), &af_sp, sizeof(af_sp));
    memcpy(af_pkt.data() + sizeof(af_sp), &af, sizeof(af));
    if (pw_bytes > 0) memcpy(af_pkt.data() + sizeof(af_sp) + sizeof(af), pw_u16.data(), pw_bytes);
    uint32_t tick = cs.sd.dwReserved1;
    memcpy(af_pkt.data() + sizeof(af_sp) + sizeof(af) + pw_bytes, &tick, sizeof(tick));
    if (!dp4_send_all(csock, af_pkt.data(), af_pkt.size(), 1000)) return fail_cleanup(E_FAIL);

    /* Step 4: read ADDFORWARDREPLY (cmd 36) or SUPERENUMPLAYERSREPLY (cmd 41) */
    if (!dp4_recv_from_peers_or_accept(lsock, peers, reply, 1500)) return fail_cleanup(E_FAIL);
    if (reply.size() < sizeof(DP_SpHeader_) + sizeof(DP_MsgHeader_)) return fail_cleanup(E_FAIL);
    DP_MsgHeader_ mh{};
    memcpy(&mh, reply.data() + sizeof(DP_SpHeader_), sizeof(mh));
    if (mh.magic != 0x79616c70u) return fail_cleanup(E_FAIL);
    if (mh.command == 36 && reply.size() >= sizeof(DP_SpHeader_) + sizeof(DP_AddForwardReply_)) {
        DP_AddForwardReply_ afr{};
        memcpy(&afr, reply.data() + sizeof(DP_SpHeader_), sizeof(afr));
        return fail_cleanup(afr.result);
    }
    if (mh.command != 41) return fail_cleanup(E_FAIL);

    /* Parse initial remote players/groups and keep session sockets alive! */
    dp4_parse_super_enum_players(s, reply.data() + sizeof(DP_SpHeader_), reply.size() - sizeof(DP_SpHeader_));
    for (;;) {
        pthread_t old_th = {};
        bool need_join = false;
        tt::UnwindUndo join_undo(nullptr, DP4Obj::undo_recv_join, /*at_end=*/true);
        {
            tt::SysvScopedLock rl(s->recv_mtx);
            if (s->recv_joining || (!s->recv_thread_valid && s->recv_worker_alive)) {
                while ((s->recv_joining || (!s->recv_thread_valid && s->recv_worker_alive)) && !tt_process_only_exiter())
                    tt_cond_wait_look(&s->recv_cv, &s->recv_mtx);
                if (s->recv_joining || (!s->recv_thread_valid && s->recv_worker_alive))
                    return fail_cleanup((HRESULT)0x80004004u /* E_ABORT */);
                continue;
            }
            if (s->recv_thread_valid) {
                s->recv_stop.store(true, std::memory_order_release);
                DP4Obj::signal_wake_pipe(s->wake_pipe[1]);
                old_th = s->recv_thread;
                s->recv_thread_valid = false;
                s->recv_joining = true;
                need_join = true;
                join_undo.held(s);
            } else {
                if (s->wake_pipe[0] >= 0) { close(s->wake_pipe[0]); s->wake_pipe[0] = -1; }
                if (s->wake_pipe[1] >= 0) { close(s->wake_pipe[1]); s->wake_pipe[1] = -1; }
                {
                    tt::SysvScopedLock sl(s->send_mtx);
                    if (s->host_fd >= 0) close(s->host_fd);
                    s->host_fd = csock;
                    s->has_host_conn.store(true, std::memory_order_release);
                }
                std::vector<int> drop_fds;
                {
                    tt::SysvScopedLock l(s->mtx);
                    s->sys_player_id = id_rep.id;
                    s->host_addr_be = dst.sin_addr.s_addr;
                    s->host_port_be = dst.sin_port;
                    if (!peers.empty()) {
                        size_t total = 0;
                        if (s->peer_fds.empty()) {
                            s->peer_fds.swap(peers);
                        } else if (tt::checked_add(s->peer_fds.size(), peers.size(), &total) &&
                                   tt::try_vec_grow(s->peer_fds, total)) {
                            for (int fd : peers) s->peer_fds.push_back(fd);
                            peers.clear();
                        } else {
                            drop_fds.swap(peers);
                        }
                    }
                }
                for (int fd : drop_fds) if (fd >= 0) close(fd);
                if (pipe2(s->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
                    s->wake_pipe[0] = s->wake_pipe[1] = -1;
                }
                s->recv_stop.store(false, std::memory_order_release);
                s->add_life_ref();
                s->recv_worker_alive = true;
                if (pthread_create(&s->recv_thread, nullptr, dp4_recv_worker, s) == 0) {
                    s->recv_thread_valid = true;
                    s->recv_active.store(true, std::memory_order_release);
                } else {
                    s->recv_worker_alive = false;
                    if (s->wake_pipe[0] >= 0) { close(s->wake_pipe[0]); s->wake_pipe[0] = -1; }
                    if (s->wake_pipe[1] >= 0) { close(s->wake_pipe[1]); s->wake_pipe[1] = -1; }
                    s->drop_life_ref();
                }
                break;
            }
        }
        if (need_join) {
            pthread_join(old_th, nullptr);
            tt::SysvScopedLock rl(s->recv_mtx);
            s->recv_joining = false;
            join_undo.end();
            if (!s->recv_thread_valid) s->recv_active.store(false, std::memory_order_release);
            pthread_cond_broadcast(&s->recv_cv);
        }
    }
    return DP_OK_;
}

static HRESULT dp4_open_impl(DP4Obj *s, const void *desc, DWORD flags, bool ansi)
{
    DWORD sz = 0;
    if (!desc || !tt_probe_peek_copy(&sz, desc, 4)) return E_INVALIDARG;
    if (sz != sizeof(DPSESSIONDESC2_) || !tt_mem_readable(desc, sz)) return E_INVALIDARG;
    if ((flags & 3u) == 3u) return E_INVALIDARG; /* DPOPEN_JOIN | DPOPEN_CREATE invalid together */
    DPSESSIONDESC2_ req{};
    if (!tt_probe_peek_copy(&req, desc, sizeof(req))) return E_INVALIDARG;
    bool has_match = false;
    DP4Obj::CachedSession match{};
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        if ((flags & 1u /* DPOPEN_JOIN */) && !(flags & 2u /* DPOPEN_CREATE */)) {
            static const GUID kNull = {};
            bool want_inst = !tt_guid_eq(req.guidInstance, kNull);
            bool want_app = !tt_guid_eq(req.guidApplication, kNull);
            for (const auto &cs : s->enum_cache) {
                if ((want_inst && tt_guid_eq(cs.sd.guidInstance, req.guidInstance)) ||
                    (!want_inst && want_app && tt_guid_eq(cs.sd.guidApplication, req.guidApplication))) {
                    if (!tt::try_vec_grow(match.name_w, cs.name_w.size()) ||
                        !tt::try_str_reserve(match.name_a, cs.name_a.size()))
                        return E_OUTOFMEMORY;
                    match.sd = cs.sd;
                    match.name_w.assign(cs.name_w.begin(), cs.name_w.end());
                    match.name_a = cs.name_a;
                    match.host_addr = cs.host_addr;
                    match.host_port = cs.host_port;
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
            std::string a;
            bool oom = false;
            if (!tt_peek_guest_astr(req.lpszPasswordA, a, false, &oom)) { if (oom) return E_OUTOFMEMORY; }
            else {
                size_t need = 0;
                if (!tt::checked_add(a.size(), (size_t)1u, &need) || !tt::try_vec_grow(pw_u16, need))
                    return E_OUTOFMEMORY;
                for (unsigned char c : a) pw_u16.push_back((uint16_t)c);
            }
        } else if (!ansi && req.lpszPassword) {
            std::u16string w;
            bool oom = false;
            if (!tt_peek_guest_wstr(req.lpszPassword, w, false, &oom)) { if (oom) return E_OUTOFMEMORY; }
            else {
                size_t need = 0;
                if (!tt::checked_add(w.size(), (size_t)1u, &need) || !tt::try_vec_grow(pw_u16, need))
                    return E_OUTOFMEMORY;
                for (char16_t c : w) pw_u16.push_back((uint16_t)c);
            }
        }
        if (!tt::try_vec_grow(pw_u16, pw_u16.size() + 1u)) return E_OUTOFMEMORY;
        pw_u16.push_back(0);
        HRESULT hr = dp4_open_join_wire(s, match, pw_u16);
        if (hr != DP_OK_) return hr;
        std::vector<BYTE> sd_bytes;
        if (!tt::try_vec_grow(sd_bytes, sizeof(match.sd))) return E_OUTOFMEMORY;
        sd_bytes.assign((const BYTE *)&match.sd, (const BYTE *)&match.sd + sizeof(match.sd));
        tt::SysvScopedLock l(s->mtx);
        s->session_desc = std::move(sd_bytes);
        s->session_open = true;
        return DP_OK_;
    }
    std::vector<BYTE> sd_bytes;
    if (!tt::try_vec_grow(sd_bytes, sizeof(req))) return E_OUTOFMEMORY;
    sd_bytes.assign((const BYTE *)&req, (const BYTE *)&req + sizeof(req));
    tt::SysvScopedLock l(s->mtx);
    s->session_desc = std::move(sd_bytes);
    s->session_open = true;
    return DP_OK_;
}
static HRESULT WINAPI dp4_Open(DP4Obj *s, const void *desc, DWORD flags)
{
    return dp4_open_impl(s, desc, flags, false);
}

static DWORD dp4_msg_serialized_size(const DP4Obj::Msg &m, bool ansi)
{
    switch (m.kind) {
    case DP4Obj::MsgKind::Raw:
        return (DWORD)m.body.size();
    case DP4Obj::MsgKind::CreatePlayerOrGroup: {
        size_t sn = ansi ? (m.short_a.empty() ? 0 : m.short_a.size() + 1) : (m.short_w.empty() ? 0 : m.short_w.size() * 2);
        size_t ln = ansi ? (m.long_a.empty() ? 0 : m.long_a.size() + 1) : (m.long_w.empty() ? 0 : m.long_w.size() * 2);
        return (DWORD)(sizeof(DPMSG_CREATEPLAYERORGROUP_) + sn + ln + m.body.size());
    }
    case DP4Obj::MsgKind::AddPlayerToGroup:
        return (DWORD)sizeof(DPMSG_ADDPLAYERTOGROUP_);
    case DP4Obj::MsgKind::SetPlayerOrGroupData:
        return (DWORD)(sizeof(DPMSG_SETPLAYERORGROUPDATA_) + m.body.size());
    }
    return 0;
}

static bool dp4_msg_serialize_into(const DP4Obj::Msg &m, bool ansi, void *buf)
{
    BYTE *dst = (BYTE *)buf;
    switch (m.kind) {
    case DP4Obj::MsgKind::Raw:
        return m.body.empty() || tt_probe_poke_copy(dst, m.body.data(), m.body.size());
    case DP4Obj::MsgKind::CreatePlayerOrGroup: {
        DPMSG_CREATEPLAYERORGROUP_ hdr{};
        hdr.dwType = 0x0003 /* DPSYS_CREATEPLAYERORGROUP */;
        hdr.dwPlayerType = m.player_type;
        hdr.dpId = m.target_id;
        hdr.dwCurrentPlayers = m.cur_players;
        hdr.dwDataSize = (DWORD)m.body.size();
        hdr.dpnName.dwSize = sizeof(DPNAME_);
        hdr.dpIdParent = m.parent_id;
        hdr.dwFlags = m.flags;
        size_t off = sizeof(hdr);
        if (!m.body.empty()) {
            hdr.lpData = dst + off;
            if (!tt_probe_poke_copy(dst + off, m.body.data(), m.body.size())) return false;
            off += m.body.size();
        }
        if (ansi) {
            if (!m.short_a.empty()) {
                hdr.dpnName.lpszShortNameA = (char *)(dst + off);
                if (!tt_probe_poke_copy(dst + off, m.short_a.c_str(), m.short_a.size() + 1)) return false;
                off += m.short_a.size() + 1;
            }
            if (!m.long_a.empty()) {
                hdr.dpnName.lpszLongNameA = (char *)(dst + off);
                if (!tt_probe_poke_copy(dst + off, m.long_a.c_str(), m.long_a.size() + 1)) return false;
                off += m.long_a.size() + 1;
            }
        } else {
            if (!m.short_w.empty()) {
                hdr.dpnName.lpszShortName = (WCHAR *)(dst + off);
                if (!tt_probe_poke_copy(dst + off, m.short_w.data(), m.short_w.size() * 2)) return false;
                off += m.short_w.size() * 2;
            }
            if (!m.long_w.empty()) {
                hdr.dpnName.lpszLongName = (WCHAR *)(dst + off);
                if (!tt_probe_poke_copy(dst + off, m.long_w.data(), m.long_w.size() * 2)) return false;
                off += m.long_w.size() * 2;
            }
        }
        return tt_probe_poke_copy(dst, &hdr, sizeof(hdr));
    }
    case DP4Obj::MsgKind::AddPlayerToGroup: {
        DPMSG_ADDPLAYERTOGROUP_ hdr{};
        hdr.dwType = 0x0007 /* DPSYS_ADDPLAYERTOGROUP */;
        hdr.dpIdGroup = m.group_id;
        hdr.dpIdPlayer = m.target_id;
        return tt_probe_poke_copy(dst, &hdr, sizeof(hdr));
    }
    case DP4Obj::MsgKind::SetPlayerOrGroupData: {
        DPMSG_SETPLAYERORGROUPDATA_ hdr{};
        hdr.dwType = 0x0102 /* DPSYS_SETPLAYERORGROUPDATA */;
        hdr.dwPlayerType = m.player_type;
        hdr.dpId = m.target_id;
        hdr.dwDataSize = (DWORD)m.body.size();
        if (!m.body.empty()) {
            hdr.lpData = dst + sizeof(hdr);
            if (!tt_probe_poke_copy(dst + sizeof(hdr), m.body.data(), m.body.size())) return false;
        }
        return tt_probe_poke_copy(dst, &hdr, sizeof(hdr));
    }
    }
    return true;
}

static HRESULT dp4_receive_impl(DP4Obj *s, DWORD *pFrom, DWORD *pTo, DWORD flags, void *buf, DWORD *psz, bool ansi)
{
    DWORD have = 0;
    if (!psz || !tt_mem_writable(psz, 4) || !tt_probe_peek_copy(&have, psz, sizeof(DWORD))) return DPERR_INVALIDPARAMS_;
    bool filter_to = (flags & 0x2u /* DPRECEIVE_TOPLAYER */) != 0;
    bool filter_from = (flags & 0x4u /* DPRECEIVE_FROMPLAYER */) != 0;
    bool peek_only = (flags & 0x8u /* DPRECEIVE_PEEK */) != 0;
    DWORD want_from = 0, want_to = 0;
    if (filter_from) {
        if (!pFrom || !tt_probe_peek_copy(&want_from, pFrom, sizeof(DWORD))) return DPERR_INVALIDPARAMS_;
    }
    if (filter_to) {
        if (!pTo || !tt_probe_peek_copy(&want_to, pTo, sizeof(DWORD))) return DPERR_INVALIDPARAMS_;
    }
    DP4Obj::Msg msg_copy{};
    DWORD need = 0;
    bool too_small = false;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        size_t match_idx = s->inbox.size();
        for (size_t i = 0; i < s->inbox.size(); i++) {
            const auto &m = s->inbox[i];
            if (filter_from && m.from != want_from) continue;
            if (filter_to && m.to != want_to) continue;
            match_idx = i;
            break;
        }
        if (match_idx == s->inbox.size()) return DPERR_NOMESSAGES_;
        const auto &m = s->inbox[match_idx];
        need = dp4_msg_serialized_size(m, ansi);
        if (!buf || have < need) {
            too_small = true;
        } else if (peek_only) {
            if (!dp_try_copy_msg(msg_copy, m)) return E_OUTOFMEMORY;
        } else {
            msg_copy = std::move(s->inbox[match_idx]);
            s->inbox.erase(s->inbox.begin() + (long)match_idx);
        }
    }
    auto requeue_msg = [&]() {
        if (!peek_only) {
            tt::SysvScopedLock l(s->mtx);
            if (tt::try_deque_push_ok(s->inbox))
                s->inbox.push_front(std::move(msg_copy));
        }
    };
    if (!tt::com_poke_u32_ms(psz, need)) {
        if (!too_small) requeue_msg();
        return E_POINTER;
    }
    if (too_small) return DPERR_BUFFERTOOSMALL_;
    if (need > 0 && (!tt_mem_writable(buf, need) || !dp4_msg_serialize_into(msg_copy, ansi, buf))) {
        requeue_msg();
        return E_POINTER;
    }
    if (pFrom) (void)tt::com_poke_u32_ms(pFrom, msg_copy.from);
    if (pTo) (void)tt::com_poke_u32_ms(pTo, msg_copy.to);
    return DP_OK_;
}
static HRESULT WINAPI dp4_Receive(DP4Obj *s, DWORD *pFrom, DWORD *pTo, DWORD flags, void *buf, DWORD *psz)
{
    return dp4_receive_impl(s, pFrom, pTo, flags, buf, psz, false);
}
static HRESULT WINAPI dp4_Send(DP4Obj *s, DWORD from, DWORD to, DWORD flags, void *buf, DWORD sz)
{
    if (sz > 0xFFFFFu - sizeof(DP_SpHeader_) - sizeof(DP_GameMsgWire_)) return E_INVALIDARG;
    if (sz > 0 && !buf) return E_POINTER;
    std::vector<BYTE> data;
    if (sz > 0) {
        if (!tt::try_vec_grow(data, sz)) return E_OUTOFMEMORY;
        data.resize(sz);
        if (!tt_peek_copy(data.data(), buf, sz)) return E_POINTER;
    }
    std::vector<HANDLE> evs;
    bool send_tcp = false;
    bool send_udp = false;
    uint32_t udp_addr = 0;
    uint16_t udp_port = 0;
    uint16_t lport_be = 0;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        auto fit = s->players.find(from);
        if (fit == s->players.end() || !fit->second.is_local || fit->second.is_sysplayer)
            return DPERR_INVALIDPLAYER_;
        bool to_all = (to == 0 /* DPID_ALLPLAYERS */);
        bool to_local = false, to_remote = false;
        if (!to_all) {
            auto tit = s->players.find(to);
            if (tit != s->players.end() && !tit->second.is_sysplayer) {
                to_local = tit->second.is_local;
                to_remote = !tit->second.is_local;
                if (to_remote) {
                    udp_addr = tit->second.udp_addr_be;
                    udp_port = tit->second.udp_port_be;
                }
            } else if (!s->groups.count(to)) {
                return DPERR_INVALIDPARAMS_;
            } else {
                to_remote = true;
            }
        }
        if (!to_all && to == from) return DP_OK_;
        std::vector<DP4Obj::Msg> staged;
        if (to_all) {
            for (const auto &kv : s->players) {
                if (!kv.second.is_local || kv.second.is_sysplayer || kv.first == from) continue;
                DP4Obj::Msg m{};
                m.kind = DP4Obj::MsgKind::Raw;
                m.from = from;
                m.to = kv.first;
                if (!tt::try_vec_grow(m.body, data.size()) ||
                    !tt::try_vec_grow(staged, staged.size() + 1u) ||
                    (kv.second.event && !tt::try_vec_grow(evs, evs.size() + 1u)))
                    return E_OUTOFMEMORY;
                m.body.assign(data.begin(), data.end());
                staged.push_back(std::move(m));
                if (kv.second.event) evs.push_back(kv.second.event);
            }
            if (!staged.empty()) {
                if (!tt::try_deque_push_n_ok(s->inbox, staged.size())) return E_OUTOFMEMORY;
                for (auto &m : staged) s->inbox.push_back(std::move(m));
                staged.clear();
            }
        } else if (to_local) {
            DP4Obj::Msg m{};
            m.kind = DP4Obj::MsgKind::Raw;
            m.from = from;
            m.to = to;
            auto tit = s->players.find(to);
            HANDLE tev = (tit != s->players.end()) ? tit->second.event : nullptr;
            if (!tt::try_vec_grow(m.body, data.size()) ||
                (tev && !tt::try_vec_grow(evs, evs.size() + 1u)) ||
                !tt::try_deque_push_ok(s->inbox))
                return E_OUTOFMEMORY;
            m.body.assign(data.begin(), data.end());
            s->inbox.push_back(std::move(m));
            if (tev) evs.push_back(tev);
        }
        lport_be = s->listen_port_be;
        if (s->has_host_conn.load(std::memory_order_acquire) && (to_all || to_remote)) {
            if (flags & 1u /* DPSEND_GUARANTEED */) send_tcp = true;
            else {
                send_udp = true;
                if (!udp_port) udp_port = s->host_udp_port_be;
            }
        }
    }
    dp4_signal_events(evs);
    if (send_tcp) {
        size_t total = sizeof(DP_SpHeader_) + sizeof(DP_GameMsgWire_) + data.size();
        if (total > 0xFFFFFu) return E_INVALIDARG;
        std::vector<uint8_t> pkt(total, 0);
        DP_SpHeader_ sp{};
        sp.mixed = 0xfab00000u + (uint32_t)total;
        sp.addr.sin_family = AF_INET;
        sp.addr.sin_port = lport_be;
        DP_GameMsgWire_ gm = { from, to };
        memcpy(pkt.data(), &sp, sizeof(sp));
        memcpy(pkt.data() + sizeof(sp), &gm, sizeof(gm));
        if (!data.empty()) memcpy(pkt.data() + sizeof(sp) + sizeof(gm), data.data(), data.size());
        dp4_send_host(s, pkt.data(), pkt.size());
    } else if (send_udp) {
        size_t total = sizeof(DP_GameMsgWire_) + data.size();
        std::vector<uint8_t> pkt(total, 0);
        DP_GameMsgWire_ gm = { from, to };
        memcpy(pkt.data(), &gm, sizeof(gm));
        if (!data.empty()) memcpy(pkt.data() + sizeof(gm), data.data(), data.size());
        dp4_send_udp_to(s, udp_addr, udp_port, pkt.data(), pkt.size());
    }
    return DP_OK_;
}
static HRESULT WINAPI dp4_SetGroupData(DP4Obj *s, DWORD id, void *buf, DWORD sz, DWORD)
{
    std::vector<BYTE> copy;
    HRESULT hr = dp_copy_guest_bytes(buf, sz, copy, E_POINTER);
    if (hr < 0) return hr;
    tt::SysvScopedLock l(s->mtx);
    auto it = s->groups.find(id);
    if (it == s->groups.end()) return DPERR_INVALIDGROUP_;
    it->second.data = std::move(copy);
    return DP_OK_;
}
static HRESULT WINAPI dp4_SetGroupName(DP4Obj *s, DWORD id, void *, DWORD) { tt::ScopedLock l(s->mtx); return s->groups.count(id) ? DP_OK_ : DPERR_INVALIDGROUP_; }
static HRESULT WINAPI dp4_SetPlayerData(DP4Obj *s, DWORD id, void *buf, DWORD sz, DWORD)
{
    std::vector<BYTE> copy;
    HRESULT hr = dp_copy_guest_bytes(buf, sz, copy, E_POINTER);
    if (hr < 0) return hr;
    tt::SysvScopedLock l(s->mtx);
    auto it = s->players.find(id);
    if (it == s->players.end()) return DPERR_INVALIDPLAYER_;
    it->second.data = std::move(copy);
    return DP_OK_;
}
static HRESULT WINAPI dp4_SetPlayerName(DP4Obj *s, DWORD id, void *, DWORD) { tt::ScopedLock l(s->mtx); return s->players.count(id) ? DP_OK_ : DPERR_INVALIDPLAYER_; }
static HRESULT WINAPI dp4_SetSessionDesc(DP4Obj *s, const void *desc, DWORD) { return dp4_Open(s, desc, 0); }
static HRESULT WINAPI dp4_AddGroupToGroup(DP4Obj *, DWORD, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp4_CreateGroupInGroup(DP4Obj *s, DWORD, DWORD *pid, void *n, void *d, DWORD sz, DWORD f) { return dp4_CreateGroup(s, pid, n, d, sz, f); }
static HRESULT WINAPI dp4_DelGroupFromGroup(DP4Obj *, DWORD, DWORD) { return DP_OK_; }
static HRESULT dp4_enum_conn_impl(bool unicode, void *cb, void *ctx, DWORD dwFlags)
{
    constexpr DWORD DPCONNECTION_DIRECTPLAY_      = 0x00000001u;
    constexpr DWORD DPCONNECTION_DIRECTPLAYLOBBY_ = 0x00000002u;
    if (!cb || !tt_code_callable(cb)) return E_INVALIDARG;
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
        DWORD cb_flags = dwFlags ? (dwFlags & (DPCONNECTION_DIRECTPLAY_ | DPCONNECTION_DIRECTPLAYLOBBY_)) : DPCONNECTION_DIRECTPLAY_;
        StackGuid sg(*sp.guid);
        if (!sg) return E_OUTOFMEMORY;
        BOOL cont;
        { tt::AppCall app; cont = ((EnumConnCb)cb)(sg.ptr(), conn, sizeof(conn), &nm, cb_flags, ctx); }
        if (!cont)
            break;
    }
    return DP_OK_;
}
static HRESULT WINAPI dp4_EnumConnectionsW(DP4Obj *s, const GUID *, void *cb, void *ctx, DWORD dwFlags)
{
    if (!s) return dp4_enum_conn_impl(true, cb, ctx, dwFlags);
    tt::UnwindUndo self_undo(s, [](void *p) { dp4_Release((DP4Obj *)p); });
    dp4_AddRef(s);
    HRESULT hr = dp4_enum_conn_impl(true, cb, ctx, dwFlags);
    self_undo.end();
    dp4_Release(s);
    return hr;
}
static HRESULT WINAPI dp4a_EnumConnectionsA(void *p, const GUID *, void *cb, void *ctx, DWORD dwFlags)
{
    DP4Obj *s = p ? dp4_from_a(p) : nullptr;
    if (!s) return dp4_enum_conn_impl(false, cb, ctx, dwFlags);
    tt::UnwindUndo self_undo(s, [](void *x) { dp4_Release((DP4Obj *)x); });
    dp4_AddRef(s);
    HRESULT hr = dp4_enum_conn_impl(false, cb, ctx, dwFlags);
    self_undo.end();
    dp4_Release(s);
    return hr;
}
static HRESULT WINAPI dp4_EnumGroupsInGroup(DP4Obj *, DWORD, GUID *, void *, void *, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp4_GetGroupConnSettings(DP4Obj *, DWORD, DWORD, void *, DWORD *p) { if (p) (void)tt::com_poke_u32_ms(p, 0u); return DP_OK_; }
static HRESULT WINAPI dp4_InitConnection(DP4Obj *s, void *conn, DWORD flags)
{
    if (!conn || !tt_mem_readable(conn, 20)) return E_INVALIDARG;
    if (flags != 0) return DPERR_INVALIDFLAGS_;
    GUID sp_guid = DPSPGUID_TCPIP_;
    GUID hdr_type{};
    DWORD hdr_sz = 0;
    if (!tt_probe_peek_copy(&hdr_type, conn, 16) || !tt_probe_peek_copy(&hdr_sz, (const BYTE *)conn + 16, 4))
        return E_INVALIDARG;
    if (tt_guid_eq(hdr_type, DPAID_TotalSize_) && hdr_sz == 4 && tt_mem_readable(conn, 24)) {
        DWORD total_sz = 0;
        if (tt_probe_peek_copy(&total_sz, (const BYTE *)conn + 20, 4)) {
            std::vector<BYTE> snap;
            if (total_sz >= 24 && dp_copy_guest_bytes(conn, total_sz, snap, E_INVALIDARG) >= 0) {
                size_t off = 24;
                while (off + 20 <= snap.size()) {
                    GUID ctype{};
                    DWORD csz = 0;
                    memcpy(&ctype, snap.data() + off, 16);
                    memcpy(&csz, snap.data() + off + 16, 4);
                    off += 20;
                    if (csz > snap.size() - off) break;
                    if (tt_guid_eq(ctype, DPAID_ServiceProvider_) && csz == sizeof(GUID)) {
                        memcpy(&sp_guid, snap.data() + off, sizeof(GUID));
                        break;
                    }
                    off += csz;
                }
            }
        }
    }
    return dp4_Initialize(s, &sp_guid);
}
static HRESULT WINAPI dp4_SecureOpen(DP4Obj *s, const void *d, DWORD f, const void *, const void *) { return dp4_Open(s, d, f); }
static HRESULT WINAPI dp4_SendChat(DP4Obj *, DWORD, DWORD, DWORD, void *) { return DP_OK_; }
static HRESULT WINAPI dp4_SetGroupConnSettings(DP4Obj *, DWORD, DWORD, void *) { return DP_OK_; }
static HRESULT WINAPI dp4_StartSession(DP4Obj *, DWORD, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp4_GetGroupFlags(DP4Obj *, DWORD, DWORD *p) { if (p) (void)tt::com_poke_u32_ms(p, 0u); return DP_OK_; }
static HRESULT WINAPI dp4_GetGroupParent(DP4Obj *, DWORD, DWORD *p) { if (p) (void)tt::com_poke_u32_ms(p, 0u); return DP_OK_; }
static HRESULT WINAPI dp4_GetPlayerAccount(DP4Obj *, DWORD, DWORD, void *, DWORD *p) { if (p) (void)tt::com_poke_u32_ms(p, 0u); return DP_OK_; }
static HRESULT WINAPI dp4_GetPlayerFlags(DP4Obj *, DWORD, DWORD *p) { if (p) (void)tt::com_poke_u32_ms(p, 0u); return DP_OK_; }
static HRESULT WINAPI dp4_GetGroupOwner(DP4Obj *, DWORD, DWORD *p) { if (p) (void)tt::com_poke_u32_ms(p, 0u); return DP_OK_; }
static HRESULT WINAPI dp4_SetGroupOwner(DP4Obj *, DWORD, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp4_SendEx(DP4Obj *s, DWORD f, DWORD t, DWORD fl, void *b, DWORD sz, DWORD, DWORD, void *, DWORD *) { return dp4_Send(s, f, t, fl, b, sz); }
static HRESULT WINAPI dp4_GetMsgQueue(DP4Obj *s, DWORD fromId, DWORD toId, DWORD flags, DWORD *pm, DWORD *pb)
{
    if ((flags & ~3u) != 0 || (flags & 3u) == 3u) return DPERR_INVALIDFLAGS_;
    DWORD cnt = 0, bytes = 0;
    {
        tt::ScopedLock l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        if (fromId != 0) {
            auto it = s->players.find(fromId);
            if (it == s->players.end() || it->second.is_sysplayer) return DPERR_INVALIDPLAYER_;
        }
        if (toId != 0) {
            auto it = s->players.find(toId);
            if (it == s->players.end() || !it->second.is_local || it->second.is_sysplayer) return DPERR_INVALIDPLAYER_;
        }
        if (flags == 0 || flags == 2u /* DPMESSAGEQUEUE_RECEIVE */) {
            for (const auto &m : s->inbox) {
                if (fromId != 0 && m.from != fromId) continue;
                if (toId != 0 && m.to != toId) continue;
                cnt++;
                /* Win11: both ANSI and Unicode GetMessageQueue return the Unicode message byte size. */
                bytes += dp4_msg_serialized_size(m, false);
            }
        }
    }
    if (pm) (void)tt::com_poke_u32_ms(pm, cnt);
    if (pb) (void)tt::com_poke_u32_ms(pb, bytes);
    return DP_OK_;
}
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
static HRESULT WINAPI dp4a_EnumGroupPlayers(void *p, DWORD g, GUID *i, void *cb, void *ctx, DWORD f) { return dp4_enum_group_players_impl(dp4_from_a(p), g, i, cb, ctx, f, true); }
static HRESULT WINAPI dp4a_EnumGroups(void *p, GUID *i, void *cb, void *ctx, DWORD f) { return dp4_enum_players_or_groups_impl(dp4_from_a(p), i, cb, ctx, f, true, true); }
static HRESULT WINAPI dp4a_EnumPlayers(void *p, GUID *i, void *cb, void *ctx, DWORD f) { return dp4_enum_players_or_groups_impl(dp4_from_a(p), i, cb, ctx, f, false, true); }
static HRESULT WINAPI dp4a_EnumSessions(void *p, void *d, DWORD t, void *cb, void *ctx, DWORD f) { return dp4_enum_sessions_impl(dp4_from_a(p), d, t, cb, ctx, f, true); }
static HRESULT WINAPI dp4a_GetCaps(void *p, DPCAPS_ *c, DWORD f) { return dp4_GetCaps(dp4_from_a(p), c, f); }
static HRESULT WINAPI dp4a_GetGroupData(void *p, DWORD id, void *b, DWORD *s, DWORD f) { return dp4_GetGroupData(dp4_from_a(p), id, b, s, f); }
static HRESULT WINAPI dp4a_GetGroupName(void *p, DWORD id, void *b, DWORD *s) { return dp4_get_name_impl(dp4_from_a(p), id, b, s, true, true); }
static HRESULT WINAPI dp4a_GetMsgCount(void *p, DWORD id, DWORD *c) { return dp4_GetMsgCount(dp4_from_a(p), id, c); }
static HRESULT WINAPI dp4a_GetPlayerAddr(void *p, DWORD id, void *b, DWORD *s) { return dp4_GetPlayerAddr(dp4_from_a(p), id, b, s); }
static HRESULT WINAPI dp4a_GetPlayerCaps(void *p, DWORD id, DPCAPS_ *c, DWORD f) { return dp4_GetPlayerCaps(dp4_from_a(p), id, c, f); }
static HRESULT WINAPI dp4a_GetPlayerData(void *p, DWORD id, void *b, DWORD *s, DWORD f) { return dp4_GetPlayerData(dp4_from_a(p), id, b, s, f); }
static HRESULT WINAPI dp4a_GetPlayerName(void *p, DWORD id, void *b, DWORD *s) { return dp4_get_name_impl(dp4_from_a(p), id, b, s, false, true); }
static HRESULT WINAPI dp4a_GetSessionDesc(void *p, void *b, DWORD *s) { return dp4_GetSessionDesc(dp4_from_a(p), b, s); }
static HRESULT WINAPI dp4a_Initialize(void *p, const GUID *g) { return dp4_Initialize(dp4_from_a(p), g); }
static HRESULT WINAPI dp4a_Open(void *p, const void *d, DWORD f) { return dp4_open_impl(dp4_from_a(p), d, f, true); }
static HRESULT WINAPI dp4a_Receive(void *p, DWORD *fr, DWORD *to, DWORD f, void *b, DWORD *s) { return dp4_receive_impl(dp4_from_a(p), fr, to, f, b, s, true); }
static HRESULT WINAPI dp4a_Send(void *p, DWORD fr, DWORD to, DWORD f, void *b, DWORD s) { return dp4_Send(dp4_from_a(p), fr, to, f, b, s); }
static HRESULT WINAPI dp4a_SetGroupData(void *p, DWORD id, void *b, DWORD s, DWORD f) { return dp4_SetGroupData(dp4_from_a(p), id, b, s, f); }
static HRESULT WINAPI dp4a_SetGroupName(void *p, DWORD id, void *n, DWORD f) { return dp4_SetGroupName(dp4_from_a(p), id, n, f); }
static HRESULT WINAPI dp4a_SetPlayerData(void *p, DWORD id, void *b, DWORD s, DWORD f) { return dp4_SetPlayerData(dp4_from_a(p), id, b, s, f); }
static HRESULT WINAPI dp4a_SetPlayerName(void *p, DWORD id, void *n, DWORD f) { return dp4_SetPlayerName(dp4_from_a(p), id, n, f); }
static HRESULT WINAPI dp4a_SetSessionDesc(void *p, const void *d, DWORD f) { return dp4_SetSessionDesc(dp4_from_a(p), d, f); }
static HRESULT WINAPI dp4a_CreateGroupInGroup(void *p, DWORD par, DWORD *id, void *n, void *d, DWORD s, DWORD f) { (void)par; return dp4a_CreateGroup(p, id, n, d, s, f); }
static HRESULT WINAPI dp4a_InitConnection(void *p, void *c, DWORD f) { return dp4_InitConnection(dp4_from_a(p), c, f); }
static HRESULT WINAPI dp4a_SecureOpen(void *p, const void *d, DWORD f, const void *s, const void *cr) { (void)s; (void)cr; return dp4a_Open(p, d, f); }
static HRESULT WINAPI dp4a_SendEx(void *p, DWORD fr, DWORD to, DWORD f, void *b, DWORD s, DWORD pr, DWORD tm, void *ctx, DWORD *id) { return dp4_SendEx(dp4_from_a(p), fr, to, f, b, s, pr, tm, ctx, id); }
static HRESULT WINAPI dp4a_GetMsgQueue(void *p, DWORD fr, DWORD to, DWORD f, DWORD *m, DWORD *b) { return dp4_GetMsgQueue(dp4_from_a(p), fr, to, f, m, b); }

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
    (const void *)dp4a_GetMsgQueue, (const void *)dp4_CancelMsg, (const void *)dp4_CancelPriority,
};

/* IDirectPlay (DP1) exact 25-method vtable per dplay.h */
static HRESULT WINAPI dp1_QI(void *p, const GUID *r, void **o) { return dp4_QI(dp4_from_dp1(p), r, o); }
static ULONG   WINAPI dp1_AddRef(void *p) { return dp4_AddRef(dp4_from_dp1(p)); }
static ULONG   WINAPI dp1_Release(void *p) { return dp4_Release(dp4_from_dp1(p)); }
static HRESULT WINAPI dp1_AddPlayerToGroup(void *p, DWORD g, DWORD pl) { return dp4_AddPlayerToGroup(dp4_from_dp1(p), g, pl); }
static HRESULT WINAPI dp1_Close(void *p) { return dp4_Close(dp4_from_dp1(p)); }
static HRESULT WINAPI dp1_CreatePlayer(void *p, DWORD *pid, char *, char *, HANDLE *phEv)
{
    if (phEv) (void)tt::com_clear(phEv);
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
    if (pf) (void)tt::com_poke_u32_ms(pf, 0u);
    if (pl) (void)tt::com_poke_u32_ms(pl, 0u);
    return dp4_GetPlayerName(dp4_from_dp1(p), id, nullptr, nullptr);
}
static HRESULT WINAPI dp1_Initialize(void *p, const GUID *g) { return dp4_Initialize(dp4_from_dp1(p), g); }
static HRESULT WINAPI dp1_Open(void *p, const void *d)
{
    DP4Obj *s = dp4_from_dp1(p);
    uint32_t sz = 0;
    if (!d || (uintptr_t)d + 3u < (uintptr_t)d || !tt_peek_u32(d, &sz)) return E_INVALIDARG;
    if (sz < 4 || !tt_mem_readable(d, sz)) return E_INVALIDARG;
    std::vector<BYTE> copy;
    if (!tt::try_vec_grow(copy, sz)) return E_OUTOFMEMORY;
    copy.resize(sz);
    if (!tt_peek_copy(copy.data(), d, sz)) return E_INVALIDARG;
    tt::SysvScopedLock l(s->mtx);
    if (!s->initialized) return DPERR_UNINITIALIZED_;
    s->session_desc = std::move(copy);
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
    using DpMsg = decltype(std::declval<DP4Obj>().inbox)::value_type;
    constexpr size_t dp4_probe = sizeof(DP4Obj) + (sizeof(DpMsg) > 512u ? sizeof(DpMsg) : 512u) + 32u * sizeof(void *);
    auto *o = tt::try_alloc_probe(dp4_probe) ? new (std::nothrow) DP4Obj() : nullptr;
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

static ULONG WINAPI dpl_Release(DPLobbyObj *self);
static HRESULT WINAPI TT_NOSP dpl_QI(DPLobbyObj *self, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    if (tt_guid_eq(iid, IID_IUnknown_) ||
        tt_guid_eq(iid, IID_IDirectPlayLobby_) || tt_guid_eq(iid, IID_IDirectPlayLobbyA_) ||
        tt_guid_eq(iid, IID_IDirectPlayLobby2_) || tt_guid_eq(iid, IID_IDirectPlayLobby2A_) ||
        tt_guid_eq(iid, IID_IDirectPlayLobby3_) || tt_guid_eq(iid, IID_IDirectPlayLobby3A_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        if (!tt::com_poke_ptr_ms(ppv, self)) { dpl_Release(self); return E_POINTER; }
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dpl_AddRef(DPLobbyObj *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
[[gnu::noinline]] static ULONG WINAPI dpl_Release(DPLobbyObj *self) { LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) delete self; return (ULONG)r; }
static HRESULT WINAPI dpl_Connect(DPLobbyObj *, DWORD, void **pp, void *) { if (pp) (void)tt::com_clear(pp); return DPERR_NOTLOBBIED_; }
static HRESULT WINAPI dpl_CreateAddress(DPLobbyObj *, const GUID *sp, const GUID *dt, const void *data, DWORD dsz, void *addr, DWORD *psz)
{
    GUID sp_g{}, dt_g{};
    DWORD have = 0;
    if (!tt_probe_read_guid(sp, &sp_g) || !tt_probe_read_guid(dt, &dt_g) ||
        !psz || !tt_mem_writable(psz, 4) || !tt_probe_peek_copy(&have, psz, sizeof(DWORD)))
        return E_POINTER;
    /* Two DPADDRESS chunks: SP GUID (20 + 16) + data (20 + dsz); DWORD size is wire limit */
    uint64_t need = 20ull + 16ull + 20ull + (uint64_t)dsz;
    if (need > (uint64_t)UINT32_MAX || need > (uint64_t)SIZE_MAX) return E_INVALIDARG;
    if (dsz > 0 && (!data || !tt_mem_readable(data, dsz))) return E_POINTER;
    if (!tt::com_poke_u32_ms(psz, (DWORD)need)) return E_POINTER;
    if (!addr || have < (DWORD)need) return DPERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(addr, (size_t)need)) return E_POINTER;
    BYTE *p = (BYTE *)addr;
    if (dsz > 0 && !tt_copy_guest(p + 56, data, dsz)) return E_POINTER;
    static const GUID DPAID_ServiceProvider = { 0x07d916c0, 0xe0af, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
    BYTE hdr[56];
    DWORD s1 = 16;
    memcpy(hdr,      &DPAID_ServiceProvider, 16);
    memcpy(hdr + 16, &s1, 4);
    memcpy(hdr + 20, &sp_g, 16);
    memcpy(hdr + 36, &dt_g, 16);
    memcpy(hdr + 52, &dsz, 4);
    return tt_probe_poke_copy(p, hdr, sizeof(hdr)) ? DP_OK_ : E_POINTER;
}
static HRESULT WINAPI dpl_EnumAddress(DPLobbyObj *, void *cb, const void *addr, DWORD sz, void *ctx)
{
    if (!cb || !tt_code_callable(cb) || !addr) return E_INVALIDARG;
    if (sz == 0) return DP_OK_;
    if (!tt_mem_readable(addr, sz)) return E_INVALIDARG;
    BYTE *snap = (BYTE *)tt_heap_alloc(sz, false);
    if (!snap) return E_OUTOFMEMORY;
    tt::UnwindUndo snap_undo(snap, [](void *p) { tt_heap_free(p); });
    if (!tt_peek_copy(snap, addr, sz)) {
        snap_undo.end();
        tt_heap_free(snap);
        return E_INVALIDARG;
    }
    typedef BOOL (WINAPI *EnumAddrCb)(const GUID *, DWORD, const void *, void *);
    size_t off = 0;
    while ((size_t)sz - off >= 20u) {
        const GUID *g = (const GUID *)(snap + off);
        DWORD dsz = 0;
        memcpy(&dsz, snap + off + 16, 4);
        off += 20;
        if (dsz > (size_t)sz - off) break;
        BOOL cont;
        { tt::AppCall app; cont = ((EnumAddrCb)cb)(g, dsz, snap + off, ctx); }
        if (!cont) break;
        off += dsz;
    }
    snap_undo.end();
    tt_heap_free(snap);
    return DP_OK_;
}
static HRESULT WINAPI dpl_EnumAddrTypes(DPLobbyObj *, void *cb_ptr, const GUID *sp, void *ctx, DWORD flags)
{
    GUID sp_g{};
    if (!cb_ptr || !tt_code_callable(cb_ptr) || !tt_probe_read_guid(sp, &sp_g)) return DPERR_INVALIDPARAMS_;
    if (flags != 0) return DPERR_INVALIDFLAGS_;
    typedef BOOL (WINAPI *EnumAddrTypeCb)(const GUID *, void *, DWORD);
    if (tt_guid_eq(sp_g, DPSPGUID_TCPIP_)) {
        StackGuid sg(DPAID_INet_);
        if (!sg) return E_OUTOFMEMORY;
        tt::AppCall app;
        ((EnumAddrTypeCb)cb_ptr)(sg.ptr(), ctx, 0);
    }
    return DP_OK_;
}
static HRESULT WINAPI dpl_EnumLocalApps(DPLobbyObj *, void *, void *, DWORD) { return DP_OK_; }
static HRESULT WINAPI dpl_GetConnSettings(DPLobbyObj *, DWORD, void *, DWORD *p) { if (p) (void)tt::com_poke_u32_ms(p, 0u); return DPERR_NOTLOBBIED_; }
static HRESULT WINAPI dpl_ReceiveLobbyMsg(DPLobbyObj *, DWORD, DWORD, DWORD *, void *, DWORD *p) { if (p) (void)tt::com_poke_u32_ms(p, 0u); return DPERR_NOMESSAGES_; }
static HRESULT WINAPI dpl_RunApplication(DPLobbyObj *, DWORD dwFlags, DWORD *lpdwAppID, void *lpConn, HANDLE)
{
    if (dwFlags != 0) return DPERR_INVALIDFLAGS_;
    if (!lpdwAppID || !tt_mem_writable(lpdwAppID, sizeof(DWORD)) || !lpConn) return DPERR_INVALIDPARAMS_;
    struct DPLCONNECTION_ { DWORD dwSize, dwFlags; void *lpSessionDesc; void *lpPlayerName; GUID guidSP; void *lpAddress; DWORD dwAddressSize; };
    static_assert(sizeof(DPLCONNECTION_) == (TT_64 ? 56 : 40), "DPLCONNECTION ABI");
    if (!tt_mem_readable(lpConn, sizeof(DPLCONNECTION_))) return DPERR_INVALIDPARAMS_;
    DPLCONNECTION_ c = {};
    if (!tt_peek_copy(&c, lpConn, sizeof(c))) return DPERR_INVALIDPARAMS_;
    if (c.dwSize != sizeof(DPLCONNECTION_)) return E_FAIL;
    if (!c.lpSessionDesc || !tt_mem_readable(c.lpSessionDesc, 40))
        return DPERR_INVALIDPARAMS_;
    GUID app_guid = {};
    if (!tt_peek_copy(&app_guid, (const BYTE *)c.lpSessionDesc + 24, sizeof(GUID)))
        return DPERR_INVALIDPARAMS_;
    DP8ProgReg found;
    bool ok = false;
    {
        tt::SysvScopedLock pl(g_dp8_prog_mtx);
        for (const auto &e : g_dp8_progs) {
            if (tt_guid_eq(e.guid, app_guid)) { found = e; ok = true; break; }
        }
    }
    if (!ok) return (HRESULT)0x88770078; /* DPERR_UNKNOWNAPPLICATION */
    DWORD pid = 0;
    if (!found.exe.empty() && !dp_launch_exe(found.exe, found.cmdline, found.curdir, &pid))
        return E_FAIL;
    DWORD app_id = pid ? pid : g_dp8_lob_conn.fetch_add(1, std::memory_order_relaxed);
    if (!tt_poke_copy(lpdwAppID, &app_id, sizeof(app_id))) return DPERR_INVALIDPARAMS_;
    return DP_OK_;
}
static HRESULT WINAPI dpl_SendLobbyMsg(DPLobbyObj *, DWORD, DWORD, void *, DWORD) { return DPERR_NOTLOBBIED_; }
static HRESULT WINAPI dpl_SetConnSettings(DPLobbyObj *, DWORD, DWORD, void *) { return DPERR_NOTLOBBIED_; }
static HRESULT WINAPI dpl_SetLobbyMsgEvent(DPLobbyObj *, DWORD, DWORD, HANDLE) { return DPERR_NOTLOBBIED_; }
static HRESULT WINAPI dpl_CreateCompoundAddr(DPLobbyObj *, const void *elems_raw, DWORD count, void *addr, DWORD *psz)
{
    DWORD have = 0;
    if (!psz || !tt_mem_writable(psz, sizeof(DWORD)) || !tt_peek_copy(&have, psz, sizeof(have))) return E_INVALIDARG;
    if (!elems_raw || count == 0) return E_INVALIDARG;
    struct DPCOMPOUNDADDRESSELEMENT_ { GUID guidDataType; DWORD dwDataSize; void *lpData; };
    size_t elem_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(DPCOMPOUNDADDRESSELEMENT_), &elem_bytes))
        return E_INVALIDARG;
    if (!tt_mem_readable(elems_raw, elem_bytes)) return E_INVALIDARG;
    std::vector<DPCOMPOUNDADDRESSELEMENT_> elems;
    if (!tt::try_vec_grow(elems, count)) return E_OUTOFMEMORY;
    elems.resize(count);
    if (!tt_peek_copy(elems.data(), elems_raw, elem_bytes)) return E_INVALIDARG;
    uint64_t need = 24ull; /* DPAID_TotalSize chunk (16 + 4 + 4) */
    for (DWORD i = 0; i < count; ++i) {
        if (elems[i].dwDataSize > 0 && (!elems[i].lpData || !tt_mem_readable(elems[i].lpData, elems[i].dwDataSize)))
            return E_INVALIDARG;
        uint64_t add = 20ull + (uint64_t)elems[i].dwDataSize;
        if (add > (uint64_t)UINT32_MAX - need || need + add > (uint64_t)SIZE_MAX)
            return E_OUTOFMEMORY;
        need += add;
    }
    DWORD total = (DWORD)need;
    if (!tt_poke_copy(psz, &total, sizeof(total))) return E_INVALIDARG;
    if (!addr || have < total) return DPERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(addr, (size_t)need)) return E_INVALIDARG;
    BYTE *p = (BYTE *)addr;
    BYTE hdr[24];
    DWORD sz4 = 4;
    memcpy(hdr, &DPAID_TotalSize_, 16);
    memcpy(hdr + 16, &sz4, 4);
    memcpy(hdr + 20, &total, 4);
    if (!tt_poke_copy(p, hdr, sizeof(hdr))) return E_INVALIDARG;
    p += sizeof(hdr);
    BYTE chunk[2048];
    for (DWORD i = 0; i < count; ++i) {
        BYTE ehdr[20];
        memcpy(ehdr, &elems[i].guidDataType, 16);
        memcpy(ehdr + 16, &elems[i].dwDataSize, 4);
        if (!tt_poke_copy(p, ehdr, sizeof(ehdr))) return E_INVALIDARG;
        p += sizeof(ehdr);
        for (DWORD off = 0; off < elems[i].dwDataSize; ) {
            size_t take = std::min<size_t>(sizeof(chunk), (size_t)(elems[i].dwDataSize - off));
            if (!tt_peek_copy(chunk, (const BYTE *)elems[i].lpData + off, take) ||
                !tt_poke_copy(p, chunk, take))
                return E_INVALIDARG;
            p += take;
            off += (DWORD)take;
        }
    }
    return DP_OK_;
}
static HRESULT WINAPI dpl_ConnectEx(DPLobbyObj *, DWORD, const GUID *, void **pp, void *) { if (pp) (void)tt::com_clear(pp); return DPERR_NOTLOBBIED_; }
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
    pthread_mutex_t         mtx = PTHREAD_MUTEX_INITIALIZER;
    bool               initialized = false;
    std::map<DWORD_PTR, DPNHPortReg> regs;
    DWORD_PTR          next_reg = 1;
};

static ULONG WINAPI dpnh_Release(NATHelpObj *self);
static HRESULT WINAPI TT_NOSP dpnh_QI(NATHelpObj *self, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    if (tt_guid_eq(iid, IID_IUnknown_) || tt_guid_eq(iid, IID_IDirectPlayNATHelp_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        if (!tt::com_poke_ptr_ms(ppv, self)) { dpnh_Release(self); return E_POINTER; }
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dpnh_AddRef(NATHelpObj *s) { return (ULONG)s->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
[[gnu::noinline]] static ULONG WINAPI dpnh_Release(NATHelpObj *s) { LONG r = s->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) delete s; return (ULONG)r; }
static HRESULT WINAPI dpnh_Initialize(NATHelpObj *s, DWORD)
{
    tt::ScopedLock l(s->mtx);
    if (s->initialized) return DPNHERR_ALREADYINITIALIZED_;
    s->initialized = true;
    return DPNH_OK_;
}
static HRESULT WINAPI dpnh_Close(NATHelpObj *s, DWORD)
{
    tt::SysvScopedLock l(s->mtx);
    if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
    s->initialized = false;
    s->regs.clear();
    return DPNH_OK_;
}
static HRESULT WINAPI dpnh_GetCaps(NATHelpObj *s, DPNHCAPS_ *pcaps, DWORD)
{
    DPNHCAPS_ caps = {};
    if (!pcaps || !tt_mem_writable(pcaps, sizeof(DPNHCAPS_)) || !tt_probe_peek_copy(&caps, pcaps, sizeof(caps)))
        return E_POINTER;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
        if (caps.dwSize < sizeof(DPNHCAPS_)) return E_INVALIDARG;
        caps.dwFlags = 0;
        caps.dwNumRegisteredPorts = (DWORD)s->regs.size();
        caps.dwMinLeaseTimeRemaining = s->regs.empty() ? 0u : 60000u;
        caps.dwRecommendedGetCapsInterval = 60000u;
    }
    return tt_probe_poke_copy(pcaps, &caps, sizeof(caps)) ? DPNH_OK_ : E_POINTER;
}
static HRESULT WINAPI dpnh_RegisterPorts(NATHelpObj *s, const void *sa, DWORD sa_sz, DWORD num_addr,
                                         DWORD lease_ms, DWORD_PTR *pHandle, DWORD flags)
{
    if (!sa || !pHandle || sa_sz == 0 || num_addr == 0 || !tt_mem_writable(pHandle, sizeof(DWORD_PTR)))
        return E_INVALIDARG;
    uint64_t total = 0;
    if (!tt::checked_mul((uint64_t)sa_sz, (uint64_t)num_addr, &total) || total > (uint64_t)UINT32_MAX || total > (uint64_t)SIZE_MAX)
        return E_INVALIDARG;
    std::vector<BYTE> addrs;
    HRESULT hr = dp_copy_guest_bytes(sa, (size_t)total, addrs, E_INVALIDARG);
    if (hr < 0) return hr;
    DWORD_PTR h = 0;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
        if (!tt::try_alloc_probe(sizeof(decltype(s->regs)::value_type) + 64u)) return E_OUTOFMEMORY;
        h = s->next_reg++;
        DPNHPortReg r = {};
        r.handle = h;
        r.addrs = std::move(addrs);
        r.count = num_addr;
        r.lease_ms = lease_ms ? lease_ms : 60000u;
        r.flags = flags;
        s->regs[h] = std::move(r);
    }
    if (!tt_probe_poke_copy(pHandle, &h, sizeof h)) {
        tt::SysvScopedLock l(s->mtx);
        s->regs.erase(h);
        return E_POINTER;
    }
    return DPNH_OK_;
}
static HRESULT WINAPI dpnh_GetRegisteredAddresses(NATHelpObj *s, DWORD_PTR h, void *out, DWORD *pOutSz,
                                                  DWORD *pAddrType, DWORD *pLease, DWORD)
{
    DWORD have = 0;
    if (!pOutSz || !tt_mem_writable(pOutSz, 4) || !tt_probe_peek_copy(&have, pOutSz, sizeof(DWORD))) return E_POINTER;
    std::vector<BYTE> addrs;
    DWORD lease_ms = 0;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
        auto it = s->regs.find(h);
        if (it == s->regs.end()) return E_INVALIDARG;
        addrs = it->second.addrs;
        lease_ms = it->second.lease_ms;
    }
    DWORD need = (DWORD)addrs.size();
    if (!tt::com_poke_u32_ms(pOutSz, need)) return E_POINTER;
    if (!out || have < need) return DPNHERR_BUFFERTOOSMALL_;
    if (!tt_probe_poke_copy(out, addrs.data(), need)) return E_POINTER;
    if (pAddrType) (void)tt::com_poke_u32_ms(pAddrType, 0u);
    if (pLease) (void)tt::com_poke_u32_ms(pLease, lease_ms);
    return DPNH_OK_;
}
static HRESULT WINAPI dpnh_DeregisterPorts(NATHelpObj *s, DWORD_PTR h, DWORD)
{
    tt::SysvScopedLock l(s->mtx);
    if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
    return s->regs.erase(h) ? DPNH_OK_ : E_INVALIDARG;
}
static HRESULT WINAPI dpnh_QueryAddress(NATHelpObj *s, const void *src, const void *q, void *resp, DWORD resp_sz, DWORD)
{
    if (!src || !q || !resp || resp_sz < 16 || !tt_mem_readable(src, 16) || !tt_mem_readable(q, 16) || !tt_mem_writable(resp, resp_sz))
        return E_INVALIDARG;
    {
        tt::ScopedLock l(s->mtx);
        if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
    }
    return tt_copy_guest(resp, q, std::min<DWORD>(resp_sz, 16)) ? DPNH_OK_ : E_INVALIDARG;
}
static HRESULT WINAPI dpnh_SetAlertEvent(NATHelpObj *s, HANDLE, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPNH_OK_ : DPNHERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpnh_SetAlertIOCP(NATHelpObj *s, HANDLE, DWORD_PTR, DWORD, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DPNH_OK_ : DPNHERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpnh_ExtendLease(NATHelpObj *s, DWORD_PTR h, DWORD lease_ms, DWORD)
{
    tt::ScopedLock l(s->mtx);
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
    pthread_mutex_t         mtx = PTHREAD_MUTEX_INITIALIZER;
    bool               initialized = false;
    tt::ComBox<tt::IUnknown> ds8;
    std::map<DWORD, void *> bufs_3d;
    ~DPVObj()
    {
        pthread_mutex_destroy(&mtx);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *s = static_cast<DPVObj *>(p);
        if (!s || tt_unwind_ending) return;
        if (!s->bufs_3d.empty() || s->ds8) {
            tt::UnwindUndo retry(s, destroy);
            while (!s->bufs_3d.empty()) {
                auto it = s->bufs_3d.begin();
                void *u = it->second;
                s->bufs_3d.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (u) tt::com_release_safe(static_cast<tt::IUnknown *>(u));
            }
            if (auto *n = s->ds8.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            retry.end();
        }
        delete s;
    }
};

static ULONG WINAPI dpv_Release(DPVObj *self);
static HRESULT WINAPI TT_NOSP dpv_QI(DPVObj *self, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    const GUID &want = (self->kind == DPVKind::Client) ? IID_IDirectPlayVoiceClient_
                     : (self->kind == DPVKind::Server) ? IID_IDirectPlayVoiceServer_ : IID_IDirectPlayVoiceTest_;
    if (tt_guid_eq(iid, IID_IUnknown_) || tt_guid_eq(iid, want)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        if (!tt::com_poke_ptr_ms(ppv, self)) { dpv_Release(self); return E_POINTER; }
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dpv_AddRef(DPVObj *s) { return (ULONG)s->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
[[gnu::noinline]] static ULONG WINAPI dpv_Release(DPVObj *s) { LONG r = s->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) DPVObj::destroy(s); return (ULONG)r; }
static HRESULT WINAPI dpv_Initialize(DPVObj *s, void *pTransport, void *, void *, DWORD *, DWORD)
{
    if (!pTransport) return DVERR_NOTRANSPORT_;
    tt::ScopedLock l(s->mtx);
    s->initialized = true;
    return DV_OK_;
}
static HRESULT WINAPI dpv_Connect(DPVObj *s, void *, void *, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_Disconnect(DPVObj *s, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_StartSession(DPVObj *s, void *, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_StopSession(DPVObj *s, DWORD) { tt::ScopedLock l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_GetSessionDesc(DPVObj *s, void *) { tt::ScopedLock l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_SetSessionDesc(DPVObj *s, void *) { tt::ScopedLock l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_GetClientCfg(DPVObj *s, void *) { tt::ScopedLock l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_SetClientCfg(DPVObj *s, void *) { tt::ScopedLock l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI TT_NOSP dpv_GetCaps(DPVObj *, DVCAPS_ *pcaps)
{
    DVCAPS_ caps = {};
    if (!pcaps || !tt_mem_writable(pcaps, sizeof(DVCAPS_)) || !tt_probe_peek_copy(&caps, pcaps, sizeof(caps)))
        return E_POINTER;
    if (caps.dwSize < sizeof(DVCAPS_)) return E_INVALIDARG;
    caps.dwFlags = 0;
    return tt_probe_poke_copy(pcaps, &caps, sizeof(caps)) ? DV_OK_ : E_POINTER;
}
static HRESULT WINAPI dpv_GetCompTypes(DPVObj *, void *buf, DWORD *pcb, DWORD *pcElems, DWORD dwFlags)
{
    if (!pcb || !pcElems || !tt_mem_writable(pcb, 4) || !tt_mem_writable(pcElems, 4)) return E_POINTER;
    if (dwFlags != 0) return DVERR_INVALIDFLAGS_;
    static const char16_t n0[] = u"PCM Uncompressed", n1[] = u"MS-ADPCM", n2[] = u"GSM 6.10";
    DWORD strs = (DWORD)(sizeof(n0) + sizeof(n1) + sizeof(n2));
    DWORD need = 3u * (DWORD)sizeof(DVCOMPRESSIONINFO_) + strs;
    /* Win11 writes *pcElems before reading *pcb so aliasing pcb == pcElems yields BUFFERTOOSMALL with *pcb = need */
    if (!tt::com_poke_u32_ms(pcElems, 3u)) return E_POINTER;
    DWORD have = 0;
    if (!tt_probe_peek_copy(&have, pcb, sizeof(DWORD))) return E_POINTER;
    if (!tt::com_poke_u32_ms(pcb, need)) return E_POINTER;
    if (have < need) return DVERR_BUFFERTOOSMALL_;
    if (!buf || !tt_mem_writable(buf, need)) return E_POINTER;
    BYTE *sp = (BYTE *)buf + 3u * sizeof(DVCOMPRESSIONINFO_);
    const GUID *gs[3] = { &DPVCTGUID_NONE_, &DPVCTGUID_ADPCM_, &DPVCTGUID_GSM_ };
    const char16_t *ns[3] = { n0, n1, n2 };
    const size_t nsz[3] = { sizeof(n0), sizeof(n1), sizeof(n2) };
    const DWORD bps[3] = { 64000, 32800, 13000 };
    for (int i = 0; i < 3; i++) {
        if (!tt_probe_poke_copy(sp, ns[i], nsz[i])) return E_POINTER;
        DVCOMPRESSIONINFO_ info = {};
        info.dwSize = 80; /* Win11 dpvoice.dll always reports dwSize = 80 */
        info.guidType = *gs[i];
        info.lpszName = (WCHAR *)sp;
        info.lpszDescription = nullptr;
        info.dwFlags = 0;
        info.dwMaxBitsPerSecond = bps[i];
        if (!tt_probe_poke_copy((BYTE *)buf + (size_t)i * sizeof(DVCOMPRESSIONINFO_), &info, sizeof(info)))
            return E_POINTER;
        sp += nsz[i];
    }
    return DV_OK_;
}
static HRESULT WINAPI dpv_SetTargetsCli(DPVObj *, DWORD *, DWORD, DWORD) { return DV_OK_; }
static HRESULT WINAPI dpv_GetTargetsCli(DPVObj *, DWORD *, DWORD *p, DWORD) { if (p) (void)tt::com_poke_u32_ms(p, 0u); return DV_OK_; }
static HRESULT WINAPI dpv_SetTargetsSrv(DPVObj *, DWORD, DWORD *, DWORD, DWORD) { return DV_OK_; }
static HRESULT WINAPI dpv_GetTargetsSrv(DPVObj *, DWORD, DWORD *, DWORD *p, DWORD) { if (p) (void)tt::com_poke_u32_ms(p, 0u); return DV_OK_; }
static HRESULT WINAPI dpv_Create3DBuf(DPVObj *s, DWORD dvid, void *lpdsSrc, DWORD, DWORD, void **pp)
{
    if (!tt_probe_out_ptr(pp)) return E_POINTER;
    { tt::SysvScopedLock l(s->mtx); if (!s->initialized) return DVERR_NOTINITIALIZED_; }
    static const GUID IID_IDirectSound3DBuffer_ = { 0x279AFA86, 0x4981, 0x11CE, { 0xA5,0x21,0x00,0x20,0xAF,0x0B,0xE5,0x60 } };
    if (lpdsSrc) {
        if (!tt_probe_com_slots(lpdsSrc, { 0, 1, 2 }, false)) return E_INVALIDARG;
        StackGuid sg(IID_IDirectSound3DBuffer_);
        if (!sg) return E_OUTOFMEMORY;
        void *b3d = nullptr;
        HRESULT hr = E_NOINTERFACE;
        { tt::AppCall app; hr = static_cast<tt::IUnknown *>(lpdsSrc)->QueryInterface(*sg.ptr(), &b3d); }
        if (hr < 0 || !b3d) return hr < 0 ? hr : E_NOINTERFACE;
        if (!tt::com_poke_ptr_ms(pp, b3d)) {
            tt::com_release_safe(static_cast<tt::IUnknown *>(b3d));
            return E_POINTER;
        }
        return DV_OK_;
    }
    /* Create a real DirectSound secondary 3D buffer via dsound!DirectSoundCreate8 (zero COM calls under s->mtx). */
    typedef HRESULT (WINAPI *dsc8_t)(const GUID *, void **, void *);
    auto pDSC8 = (dsc8_t)DPLAY_BUILTIN("dsound", "DirectSoundCreate8");
    if (!pDSC8) return E_FAIL;
    tt::ComBox<tt::IUnknown> ds_holder;
    {
        tt::SysvScopedLock l(s->mtx);
        ds_holder = s->ds8;
    }
    if (!ds_holder.get()) {
        void *ds_raw = nullptr;
        HRESULT hr = pDSC8(nullptr, &ds_raw, nullptr);
        if (hr < 0 || !ds_raw) return hr < 0 ? hr : E_FAIL;
        tt::UnwindUndo ds_undo(ds_raw, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        typedef HRESULT (WINAPI *scl_t)(void *, HWND, DWORD);
        typedef HWND (WINAPI *gdw_t)(void);
        auto pGDW = (gdw_t)DPLAY_BUILTIN("user32", "GetDesktopWindow");
        void *scl_fn = nullptr;
        if (tt_peek_com_slot(ds_raw, 6, &scl_fn) && tt_code_callable(scl_fn)) {
            HWND hw = pGDW ? pGDW() : nullptr;
            tt::AppCall app;
            ((scl_t)scl_fn)(ds_raw, hw, 2 /* DSSCL_PRIORITY */);
        }
        ds_undo.end();
        auto box = tt::ComBox<tt::IUnknown>::adopt(static_cast<tt::IUnknown *>(ds_raw));
        if (!box) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(s->mtx);
            if (!s->ds8) s->ds8 = box;
            ds_holder = s->ds8;
        }
    }
    void *ds = ds_holder.get();
    struct WFEX_ { WORD tag, ch; DWORD sps, abps; WORD ba, bps, cb; };
    struct DSBD_ { DWORD sz, flags, bytes, res; WFEX_ *wf; GUID alg; };
    WFEX_ wf = { 1 /* PCM */, 1, 22050, 44100, 2, 16, 0 };
    DSBD_ bd = { sizeof(DSBD_), 0x00008010u /* DSBCAPS_GLOBALFOCUS|DSBCAPS_CTRL3D */, 44100, 0, &wf, {} };
    typedef HRESULT (WINAPI *csb_t)(void *, const DSBD_ *, void **, void *);
    void *csb_fn = nullptr;
    if (!tt_peek_com_slot(ds, 3, &csb_fn) || !tt_code_callable(csb_fn)) {
        ds_holder.reset();
        return E_FAIL;
    }
    void *sb = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = ((csb_t)csb_fn)(ds, &bd, &sb, nullptr); }
    ds_holder.reset();
    if (hr < 0 || !sb) return hr < 0 ? hr : E_FAIL;
    StackGuid sg(IID_IDirectSound3DBuffer_);
    if (!sg) {
        static_cast<tt::IUnknown *>(sb)->Release();
        return E_OUTOFMEMORY;
    }
    void *b3d = nullptr;
    hr = static_cast<tt::IUnknown *>(sb)->QueryInterface(*sg.ptr(), &b3d);
    static_cast<tt::IUnknown *>(sb)->Release();
    if (hr < 0 || !b3d) return hr < 0 ? hr : E_NOINTERFACE;
    /* AddRef off-lock for the internal map slot before taking s->mtx. */
    static_cast<tt::IUnknown *>(b3d)->AddRef();
    void *old = nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock l(s->mtx);
        auto it = s->bufs_3d.find(dvid);
        if (it != s->bufs_3d.end()) {
            old = it->second;
            it->second = b3d;
        } else if (!dp_map_can_insert(s->bufs_3d)) {
            oom = true;
        } else {
            s->bufs_3d.emplace(dvid, b3d);
        }
    }
    if (oom) {
        tt::com_release_safe(static_cast<tt::IUnknown *>(b3d));
        tt::com_release_safe(static_cast<tt::IUnknown *>(b3d));
        return E_OUTOFMEMORY;
    }
    if (old && tt_probe_com_slots(old, { 2 }, false)) { tt::AppCall app; static_cast<tt::IUnknown *>(old)->Release(); }
    if (!tt::com_poke_ptr_ms(pp, b3d)) {
        tt::com_release_safe(static_cast<tt::IUnknown *>(b3d));
        return E_POINTER;
    }
    return DV_OK_;
}
static HRESULT WINAPI dpv_Delete3DBuf(DPVObj *s, DWORD dvid, void **pp)
{
    void *user_buf = nullptr;
    if (!pp || !tt_mem_writable(pp, sizeof(void *)) || !tt_probe_peek_copy(&user_buf, pp, sizeof(user_buf)))
        return E_POINTER;
    void *old = nullptr;
    {
        tt::SysvScopedLock l(s->mtx);
        if (!s->initialized) return DVERR_NOTINITIALIZED_;
        auto it = s->bufs_3d.find(dvid);
        if (it != s->bufs_3d.end()) {
            old = it->second;
            s->bufs_3d.erase(it);
        }
    }
    if (!tt::com_clear(pp)) {
        if (old && tt_probe_com_slots(old, { 2 }, false)) {
            tt::AppCall app;
            static_cast<tt::IUnknown *>(old)->Release();
        }
        return E_POINTER;
    }
    if (user_buf && tt_probe_com_slots(user_buf, { 2 }, false)) {
        tt::AppCall app;
        static_cast<tt::IUnknown *>(user_buf)->Release();
    }
    if (old && tt_probe_com_slots(old, { 2 }, false)) {
        tt::AppCall app;
        static_cast<tt::IUnknown *>(old)->Release();
    }
    return DV_OK_;
}
static HRESULT WINAPI dpv_SetNotifyMask(DPVObj *, DWORD *, DWORD) { return DV_OK_; }
static HRESULT WINAPI dpv_GetSoundDevCfg(DPVObj *, void *, DWORD *p) { if (p) (void)tt::com_poke_u32_ms(p, 0u); return DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_CheckAudioSetup(DPVObj *, const GUID *, const GUID *, HANDLE, DWORD) { return DV_OK_; }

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

static ULONG WINAPI dpcf_Release(DPClassFactory *s);
static HRESULT WINAPI TT_NOSP dpcf_QI(DPClassFactory *s, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    if (tt_guid_eq(iid, IID_IUnknown_) || tt_guid_eq(iid, IID_IClassFactory_)) {
        s->ref.fetch_add(1, std::memory_order_relaxed);
        if (!tt::com_poke_ptr_ms(ppv, s)) { dpcf_Release(s); return E_POINTER; }
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dpcf_AddRef(DPClassFactory *s) { return (ULONG)s->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
[[gnu::noinline]] static ULONG WINAPI dpcf_Release(DPClassFactory *s) { LONG r = s->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) delete s; return (ULONG)r; }
static HRESULT WINAPI TT_NOSP dpcf_CreateInstance(DPClassFactory *s, void *pOuter, const GUID *riid, void **ppv)
{
    if (!ppv || !tt::com_clear(ppv)) return E_POINTER;
    if (pOuter) return CLASS_E_NOAGGREGATION;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    return dp_create_by_guid(s->clsid, iid, ppv);
}
static HRESULT WINAPI dpcf_LockServer(DPClassFactory *, BOOL) { return S_OK; }

static const void *const k_dpcf_vtbl[] = {
    (const void *)dpcf_QI, (const void *)dpcf_AddRef, (const void *)dpcf_Release,
    (const void *)dpcf_CreateInstance, (const void *)dpcf_LockServer,
};

static HRESULT dp_create_by_guid(const GUID &id, const GUID &riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (tt_guid_eq(id, CLSID_DirectPlay_) || tt_guid_eq(id, IID_IDirectPlay_) ||
        tt_guid_eq(id, IID_IDirectPlay2_) || tt_guid_eq(id, IID_IDirectPlay2A_) ||
        tt_guid_eq(id, IID_IDirectPlay3_) || tt_guid_eq(id, IID_IDirectPlay3A_) ||
        tt_guid_eq(id, IID_IDirectPlay4_) || tt_guid_eq(id, IID_IDirectPlay4A_)) {
        DP4Obj *o = dp4_create_obj();
        if (!o) return E_OUTOFMEMORY;
        HRESULT hr = dp4_QI(o, &riid, ppv);
        dp4_Release(o);
        return hr;
    }
    if (tt_guid_eq(id, CLSID_DirectPlayLobby_) || tt_guid_eq(id, IID_IDirectPlayLobby_) ||
        tt_guid_eq(id, IID_IDirectPlayLobbyA_) || tt_guid_eq(id, IID_IDirectPlayLobby2_) ||
        tt_guid_eq(id, IID_IDirectPlayLobby2A_) || tt_guid_eq(id, IID_IDirectPlayLobby3_) ||
        tt_guid_eq(id, IID_IDirectPlayLobby3A_)) {
        auto *o = new (std::nothrow) DPLobbyObj();
        if (!o) return E_OUTOFMEMORY;
        o->vtbl = k_dpl_vtbl;
        HRESULT hr = dpl_QI(o, &riid, ppv);
        dpl_Release(o);
        return hr;
    }
    if (tt_guid_eq(id, CLSID_DirectPlay8Address_) || tt_guid_eq(id, IID_IDirectPlay8Address_) || tt_guid_eq(id, IID_IDirectPlay8AddressIP_)) {
        DP8AddressObj *o = dp8addr_create_obj();
        if (!o) return E_OUTOFMEMORY;
        HRESULT hr = dp8addr_QI(o, &riid, ppv);
        dp8addr_Release(o);
        return hr;
    }
    if (tt_guid_eq(id, CLSID_DirectPlay8Peer_) || tt_guid_eq(id, IID_IDirectPlay8Peer_) ||
        tt_guid_eq(id, CLSID_DirectPlay8Client_) || tt_guid_eq(id, IID_IDirectPlay8Client_) ||
        tt_guid_eq(id, CLSID_DirectPlay8Server_) || tt_guid_eq(id, IID_IDirectPlay8Server_)) {
        auto *o = new (std::nothrow) DP8NetObj();
        if (!o) return E_OUTOFMEMORY;
        if (tt_guid_eq(id, CLSID_DirectPlay8Client_) || tt_guid_eq(id, IID_IDirectPlay8Client_)) {
            o->role = DP8Role::Client; o->vtbl = k_dp8client_vtbl;
        } else if (tt_guid_eq(id, CLSID_DirectPlay8Server_) || tt_guid_eq(id, IID_IDirectPlay8Server_)) {
            o->role = DP8Role::Server; o->vtbl = k_dp8server_vtbl;
        } else {
            o->role = DP8Role::Peer; o->vtbl = k_dp8peer_vtbl;
        }
        HRESULT hr = dp8net_QI(o, &riid, ppv);
        dp8net_Release(o);
        return hr;
    }
    if (tt_guid_eq(id, CLSID_DirectPlay8LobbiedApplication_) || tt_guid_eq(id, IID_IDirectPlay8LobbiedApplication_) ||
        tt_guid_eq(id, CLSID_DirectPlay8LobbyClient_) || tt_guid_eq(id, IID_IDirectPlay8LobbyClient_)) {
        auto *o = new (std::nothrow) DP8LobbyObj();
        if (!o) return E_OUTOFMEMORY;
        o->is_client = (tt_guid_eq(id, CLSID_DirectPlay8LobbyClient_) || tt_guid_eq(id, IID_IDirectPlay8LobbyClient_));
        o->vtbl = o->is_client ? k_dp8lobcli_vtbl : k_dp8lobapp_vtbl;
        HRESULT hr = dp8lob_QI(o, &riid, ppv);
        dp8lob_Release(o);
        return hr;
    }
    if (tt_guid_eq(id, CLSID_DirectPlayNATHelpPAST_) || tt_guid_eq(id, CLSID_DirectPlayNATHelpUPnP_) || tt_guid_eq(id, IID_IDirectPlayNATHelp_)) {
        auto *o = new (std::nothrow) NATHelpObj();
        if (!o) return E_OUTOFMEMORY;
        o->vtbl = k_dpnh_vtbl;
        HRESULT hr = dpnh_QI(o, &riid, ppv);
        dpnh_Release(o);
        return hr;
    }
    if (tt_guid_eq(id, CLSID_DirectPlayVoiceClient_) || tt_guid_eq(id, IID_IDirectPlayVoiceClient_) ||
        tt_guid_eq(id, CLSID_DirectPlayVoiceServer_) || tt_guid_eq(id, IID_IDirectPlayVoiceServer_) ||
        tt_guid_eq(id, CLSID_DirectPlayVoiceTest_)   || tt_guid_eq(id, IID_IDirectPlayVoiceTest_)) {
        auto *o = new (std::nothrow) DPVObj();
        if (!o) return E_OUTOFMEMORY;
        if (tt_guid_eq(id, CLSID_DirectPlayVoiceServer_) || tt_guid_eq(id, IID_IDirectPlayVoiceServer_)) {
            o->kind = DPVKind::Server; o->vtbl = k_dpvsrv_vtbl;
        } else if (tt_guid_eq(id, CLSID_DirectPlayVoiceTest_) || tt_guid_eq(id, IID_IDirectPlayVoiceTest_)) {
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
        return tt_guid_eq(clsid, CLSID_DirectPlay_) || tt_guid_eq(clsid, CLSID_DirectPlayLobby_);
    case DPDllKind::DPNet:
        return tt_guid_eq(clsid, CLSID_DirectPlay8Peer_) || tt_guid_eq(clsid, CLSID_DirectPlay8Client_) ||
               tt_guid_eq(clsid, CLSID_DirectPlay8Server_) || tt_guid_eq(clsid, CLSID_DirectPlay8Address_) ||
               tt_guid_eq(clsid, CLSID_DirectPlay8LobbiedApplication_) || tt_guid_eq(clsid, CLSID_DirectPlay8LobbyClient_) ||
               tt_guid_eq(clsid, CLSID_DirectPlay8ThreadPool_);
    case DPDllKind::DPNhPast:
        return tt_guid_eq(clsid, CLSID_DirectPlayNATHelpPAST_);
    case DPDllKind::DPNhUpnp:
        return tt_guid_eq(clsid, CLSID_DirectPlayNATHelpUPnP_);
    case DPDllKind::DPVoice:
        return tt_guid_eq(clsid, CLSID_DirectPlayVoiceClient_) || tt_guid_eq(clsid, CLSID_DirectPlayVoiceServer_) ||
               tt_guid_eq(clsid, CLSID_DirectPlayVoiceTest_);
    }
    return false;
}

[[gnu::noinline, gnu::cold]] static HRESULT WINAPI dp_get_class_object_alloc(DPDllKind dll, const GUID *clsid, const GUID *iid, void **ppv)
{
    if (dll == DPDllKind::DPNet && tt_guid_eq(*clsid, CLSID_DirectPlay8ThreadPool_)) {
        return ::tt_com_builtin_class_object(*clsid, *iid, ppv);
    }
    auto *cf = new (std::nothrow) DPClassFactory();
    if (!cf) return E_OUTOFMEMORY;
    cf->vtbl = k_dpcf_vtbl;
    cf->clsid = *clsid;
    HRESULT hr = dpcf_QI(cf, iid, ppv);
    dpcf_Release(cf);
    return hr;
}

[[gnu::noinline]] static HRESULT WINAPI TT_NOSP dp_get_class_object(DPDllKind dll, const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID clsid{}, iid{};
    if (!tt_probe_read_guid(rclsid, &clsid) || !tt_probe_read_guid(riid, &iid))
        return E_INVALIDARG;
    if (!dp_clsid_in_dll(dll, clsid)) return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    return dp_get_class_object_alloc(dll, &clsid, &iid, ppv);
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
#ifdef __x86_64__
static DWORD gdwDPlaySPRefCount = 0;
static inline DWORD *dplay_sp_ref_ptr(void) { return &gdwDPlaySPRefCount; }
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
static DWORD *g_dplay_sp_ref_low = nullptr;
static DWORD *dplay_sp_ref_ptr(void)
{
    DWORD *cur = __atomic_load_n(&g_dplay_sp_ref_low, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<DWORD *>(tt_low_data_alloc(sizeof(DWORD), alignof(DWORD)));
    if (!p) return nullptr;
    *p = 0;
    DWORD *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_dplay_sp_ref_low, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
#endif

static void dplay_sp_ref_dec(void)
{
    DWORD *ref = dplay_sp_ref_ptr();
    if (!ref) return;
    DWORD cur = __atomic_load_n(ref, __ATOMIC_RELAXED);
    while (cur > 0 && !__atomic_compare_exchange_n(ref, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
}

static HRESULT WINAPI dpws_Shutdown(void)         { dplay_sp_ref_dec(); return DP_OK_; }
static HRESULT WINAPI dpws_ShutdownEx(void *)     { dplay_sp_ref_dec(); return DP_OK_; }
static HRESULT WINAPI dpws_CreatePlayer(void *)   { return DP_OK_; }
static HRESULT WINAPI dpws_DeletePlayer(void *)   { return DP_OK_; }
static HRESULT WINAPI dpws_GetCaps(void *p)
{
    /* DPSP_GETCAPSDATA per dplaysp.h: { DPID idPlayer; LPDPCAPS lpCaps; DWORD dwFlags; IDirectPlaySP *lpISP; } */
    struct GetCapsData { DWORD idPlayer; DPCAPS_ *lpCaps; DWORD dwFlags; void *lpISP; };
    GetCapsData d = {};
    if (!p || !tt_probe_peek_copy(&d, p, sizeof(d))) return E_INVALIDARG;
    if (!d.lpCaps) return E_INVALIDARG;
    return dp4_GetCaps(nullptr, d.lpCaps, d.dwFlags);
}
static HRESULT WINAPI dpws_GetAddress(void *)     { return DP_OK_; }
static HRESULT WINAPI dpws_SendEx(void *)         { return DP_OK_; }

static HRESULT WINAPI tt_SPInit(SPINITDATA_ *lpspData)
{
    if (!lpspData || !tt_mem_writable(lpspData, sizeof(SPINITDATA_))) return E_INVALIDARG;
    SPINITDATA_ sp = {};
    if (!tt_peek_copy(&sp, lpspData, sizeof(sp))) return E_INVALIDARG;
    GUID guid = {};
    if (!sp.lpGuid || !tt_peek_copy(&guid, sp.lpGuid, sizeof(guid))) return E_INVALIDARG;
    if (!tt_guid_eq(guid, DPSPGUID_TCPIP_)) return DPERR_UNAVAILABLE_;
    if (!sp.lpCB || !tt_mem_writable(sp.lpCB, sizeof(DWORD) * 2 + sizeof(void *) * 3))
        return E_INVALIDARG;

    /* Initialize Winsock 2.0 (MAKEWORD(2, 0) = 0x0002) via ws2_32 */
    auto wsa_startup = (int (WINAPI *)(WORD, void *))DPLAY_BUILTIN("ws2_32", "WSAStartup");
    if (wsa_startup) {
        alignas(8) BYTE wsadata[512] = {};
        if (wsa_startup(0x0002, wsadata) != 0) return DPERR_UNAVAILABLE_;
    }

    DPSP_SPCALLBACKS_ *cb = sp.lpCB;
    DWORD cb_sz = 0;
    if (!tt_peek_copy(&cb_sz, &cb->dwSize, sizeof(cb_sz))) return E_INVALIDARG;
    auto set_cb = [&](size_t off, void *fn) {
        if (cb_sz == 0 || off + sizeof(void *) <= cb_sz) {
            if (tt_mem_writable((BYTE *)cb + off, sizeof(void *)))
                tt_poke_copy((BYTE *)cb + off, &fn, sizeof(void *));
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

    if (sp.lpISP) {
        IDirectPlaySPVtbl_ *vtbl = nullptr;
        IDirectPlaySPVtbl_ vtbl_snap = {};
        if (tt_peek_copy(&vtbl, &sp.lpISP->lpVtbl, sizeof(vtbl)) && vtbl &&
            tt_peek_copy(&vtbl_snap, vtbl, sizeof(vtbl_snap)) &&
            vtbl_snap.SetSPData && tt_code_callable((const void *)vtbl_snap.SetSPData)) {
            struct { void *lpISP; DWORD flags; } spdata = { sp.lpISP, 0 };
            tt::AppCall app;
            vtbl_snap.SetSPData(sp.lpISP, &spdata, sizeof(spdata), 2 /* DPSET_LOCAL */);
        }
    }

    (void)tt::com_poke_u32_ms(&lpspData->dwSPHeaderSize, 20u); /* sizeof(DPSP_MSG_HEADER) */
    (void)tt::com_poke_u32_ms(&lpspData->dwSPVersion, 0x00060000u);
    if (DWORD *ref = dplay_sp_ref_ptr()) __atomic_add_fetch(ref, 1, __ATOMIC_ACQ_REL);
    return DP_OK_;
}

/* ================================================================== Public API exports */

static HRESULT WINAPI TT_NOSP tt_DirectPlayCreate(const GUID *lpGUID, void **lplpDP, void *pUnk)
{
    if (!lpGUID || !lplpDP) return DPERR_INVALIDPARAMS_;
    if (!tt::com_clear(lplpDP)) return DPERR_INVALIDPARAMS_;
    GUID sp{};
    if (!tt_probe_read_guid(lpGUID, &sp)) return DPERR_INVALIDPARAMS_;
    if (pUnk) return CLASS_E_NOAGGREGATION;
    DP4Obj *o = dp4_create_obj();
    if (!o) return E_OUTOFMEMORY;
    if (!tt_guid_eq(sp, GUID_NULL_)) {
        dp4_Initialize(o, &sp);
    }
    if (!tt::com_poke_ptr_ms(lplpDP, &o->iface_dp1)) {
        dp4_Release(o);
        return DPERR_INVALIDPARAMS_;
    }
    return DP_OK_;
}

static HRESULT WINAPI tt_DirectPlayEnumerateA(void *lpEnumCallback, void *lpContext)
{
    if (!lpEnumCallback || !tt_code_callable(lpEnumCallback)) return E_INVALIDARG;
    typedef BOOL (WINAPI *DpEnumCbA)(const GUID *, char *, DWORD, DWORD, void *);
    char name[] = "Internet TCP/IP Connection For DirectPlay";
    StackGuid sg(DPSPGUID_TCPIP_);
    if (!sg) return E_OUTOFMEMORY;
    { tt::AppCall app; ((DpEnumCbA)lpEnumCallback)(sg.ptr(), name, 6, 0, lpContext); }
    return DP_OK_;
}

static HRESULT WINAPI tt_DirectPlayEnumerateW(void *lpEnumCallback, void *lpContext)
{
    if (!lpEnumCallback || !tt_code_callable(lpEnumCallback)) return E_INVALIDARG;
    typedef BOOL (WINAPI *DpEnumCbW)(const GUID *, WCHAR *, DWORD, DWORD, void *);
    char16_t name[] = u"Internet TCP/IP Connection For DirectPlay";
    StackGuid sg(DPSPGUID_TCPIP_);
    if (!sg) return E_OUTOFMEMORY;
    { tt::AppCall app; ((DpEnumCbW)lpEnumCallback)(sg.ptr(), (WCHAR *)name, 6, 0, lpContext); }
    return DP_OK_;
}

static HRESULT WINAPI tt_DirectPlayLobbyCreateA(const GUID *lpGUIDDSP, void **lplpDPL, void *pUnk, void *lpData, DWORD dwDataSize)
{
    (void)lpGUIDDSP; (void)lpData; (void)dwDataSize;
    if (!lplpDPL || !tt::com_clear(lplpDPL)) return E_POINTER;
    if (pUnk) return CLASS_E_NOAGGREGATION;
    auto *o = new (std::nothrow) DPLobbyObj();
    if (!o) return E_OUTOFMEMORY;
    o->vtbl = k_dpl_vtbl;
    o->unicode = false;
    if (!tt::com_poke_ptr_ms(lplpDPL, o)) {
        dpl_Release(o);
        return E_POINTER;
    }
    return DP_OK_;
}

static HRESULT WINAPI tt_DirectPlayLobbyCreateW(const GUID *lpGUIDDSP, void **lplpDPL, void *pUnk, void *lpData, DWORD dwDataSize)
{
    (void)lpGUIDDSP; (void)lpData; (void)dwDataSize;
    if (!lplpDPL || !tt::com_clear(lplpDPL)) return E_POINTER;
    if (pUnk) return CLASS_E_NOAGGREGATION;
    auto *o = new (std::nothrow) DPLobbyObj();
    if (!o) return E_OUTOFMEMORY;
    o->vtbl = k_dpl_vtbl;
    o->unicode = true;
    if (!tt::com_poke_ptr_ms(lplpDPL, o)) {
        dpl_Release(o);
        return E_POINTER;
    }
    return DP_OK_;
}

static HRESULT WINAPI tt_DirectPlay8Create(const GUID *pcIID, void **ppvInterface, void *pUnknown)
{
    if (!tt::com_clear(ppvInterface)) return E_POINTER;
    if (pUnknown) return CLASS_E_NOAGGREGATION;
    GUID iid = {};
    if (!tt_probe_read_guid(pcIID, &iid)) return E_INVALIDARG;
    if (tt_guid_eq(iid, IID_IDirectPlay8ThreadPool_)) {
        return ::tt_p123_create_dp8_threadpool(iid, ppvInterface);
    }
    if (!tt_guid_eq(iid, IID_IDirectPlay8Peer_) && !tt_guid_eq(iid, IID_IDirectPlay8Client_) &&
        !tt_guid_eq(iid, IID_IDirectPlay8Server_) && !tt_guid_eq(iid, IID_IDirectPlay8Address_) &&
        !tt_guid_eq(iid, IID_IDirectPlay8AddressIP_) && !tt_guid_eq(iid, IID_IDirectPlay8LobbiedApplication_) &&
        !tt_guid_eq(iid, IID_IDirectPlay8LobbyClient_))
        return E_INVALIDARG;
    return dp_create_by_guid(iid, iid, ppvInterface);
}

static HRESULT WINAPI tt_DirectPlayNATHelpCreate(const GUID *pIID, void **ppvInterface)
{
    if (!tt::com_clear(ppvInterface)) return E_POINTER;
    GUID iid = {};
    if (!tt_probe_read_guid(pIID, &iid)) return E_INVALIDARG;
    if (!tt_guid_eq(iid, IID_IDirectPlayNATHelp_) && !tt_guid_eq(iid, IID_IUnknown_))
        return E_NOINTERFACE;
    return dp_create_by_guid(IID_IDirectPlayNATHelp_, iid, ppvInterface);
}

static HRESULT WINAPI tt_DirectPlayVoiceCreate(const GUID *pcIID, void **ppvInterface, void *pUnknown)
{
    if (!tt::com_clear(ppvInterface)) return E_POINTER;
    if (pUnknown) return CLASS_E_NOAGGREGATION;
    GUID iid = {};
    if (!tt_probe_read_guid(pcIID, &iid)) return E_INVALIDARG;
    if (!tt_guid_eq(iid, IID_IDirectPlayVoiceClient_) && !tt_guid_eq(iid, IID_IDirectPlayVoiceServer_) &&
        !tt_guid_eq(iid, IID_IDirectPlayVoiceTest_))
        return E_NOINTERFACE;
    return dp_create_by_guid(iid, iid, ppvInterface);
}

static HRESULT WINAPI TT_NOSP tt_dplayx_DllGetClassObject(const GUID *r, const GUID *i, void **p)   { return dp_get_class_object(DPDllKind::DPlayX, r, i, p); }
static HRESULT WINAPI TT_NOSP tt_dpnet_DllGetClassObject(const GUID *r, const GUID *i, void **p)    { return dp_get_class_object(DPDllKind::DPNet, r, i, p); }
static HRESULT WINAPI TT_NOSP tt_dpnhpast_DllGetClassObject(const GUID *r, const GUID *i, void **p) { return dp_get_class_object(DPDllKind::DPNhPast, r, i, p); }
static HRESULT WINAPI TT_NOSP tt_dpnhupnp_DllGetClassObject(const GUID *r, const GUID *i, void **p) { return dp_get_class_object(DPDllKind::DPNhUpnp, r, i, p); }
static HRESULT WINAPI TT_NOSP tt_dpvoice_DllGetClassObject(const GUID *r, const GUID *i, void **p)  { return dp_get_class_object(DPDllKind::DPVoice, r, i, p); }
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
#ifdef __x86_64__
    { "gdwDPlaySPRefCount",     (void *)&gdwDPlaySPRefCount },
#endif
    { "DirectPlayEnumerate",    (void *)tt_DirectPlayEnumerateA },
    { "#1",                     (void *)tt_DirectPlayCreate },
    { "#2",                     (void *)tt_DirectPlayEnumerateA },
    { "#3",                     (void *)tt_DirectPlayEnumerateW },
    { "#4",                     (void *)tt_DirectPlayLobbyCreateA },
    { "#5",                     (void *)tt_DirectPlayLobbyCreateW },
#ifdef __x86_64__
    { "#6",                     (void *)&gdwDPlaySPRefCount },
#endif
    { "#9",                     (void *)tt_DirectPlayEnumerateA },
    { "DllCanUnloadNow",        (void *)tt_dp_DllCanUnloadNow },
    { "DllGetClassObject",      (void *)tt_dplayx_DllGetClassObject },
    { "DllRegisterServer",      (void *)tt_dp_DllRegisterServer },
    { "DllUnregisterServer",    (void *)tt_dp_DllUnregisterServer }
)

#ifndef __x86_64__
static tt_export dplayx_data_exp[2];
static tt_export_table dplayx_data_tab = { "dplayx", dplayx_data_exp, 2, NULL };
__attribute__((constructor)) static void dplayx_data_init(void)
{
    DWORD *ref = dplay_sp_ref_ptr();
    if (!ref) return;
    dplayx_data_exp[0] = { "gdwDPlaySPRefCount", (void *)ref };
    dplayx_data_exp[1] = { "#6",                 (void *)ref };
    tt_register_exports(&dplayx_data_tab);
}
#endif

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
