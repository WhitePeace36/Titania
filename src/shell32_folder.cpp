/*
 * shell32: what item ID lists mean (walk), how they are made (from paths, CSIDLs, known folder ids, parsing names)
 * and the IShellFolder2 of the desktop, My Computer, file system folders and virtual folders on top of that.
 *
 * ID lists come from programs: pidl_size measures (and checks) one before anything else looks inside.
 */
#include "shell32_ns.h"
#include "lnk.h"
#include "nls.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/call_refs.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"

#include <memory>
#include <pthread.h>
#include <string.h>
#include <wctype.h>
#include <utility>
#include <new>

#define W(s) ((const WCHAR *)(s))

TT_GUID(CLSID_MyComputer_, 0x20d04fe0, 0x3aea, 0x1069, 0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d);
TT_GUID(CLSID_MyDocuments_, 0x450d8fba, 0xad25, 0x11d0, 0x98, 0xa8, 0x08, 0x00, 0x36, 0x1b, 0x11, 0x03);
TT_GUID(CLSID_UsersFiles_, 0x59031a47, 0x3f72, 0x44a7, 0x89, 0xc5, 0x55, 0x95, 0xfe, 0x6b, 0x30, 0xee);
TT_GUID(CLSID_RecycleBin_, 0x645ff040, 0x5081, 0x101b, 0x9f, 0x08, 0x00, 0xaa, 0x00, 0x2f, 0x95, 0x4e);
TT_GUID(CLSID_ControlPanel_, 0x21ec2020, 0x3aea, 0x1069, 0xa2, 0xdd, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d);
TT_GUID(CLSID_Network_, 0x208d2c60, 0x3aea, 0x1069, 0xa2, 0xd7, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d);
TT_GUID(CLSID_Internet_, 0x871c5380, 0x42a0, 0x1069, 0xa2, 0xea, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d);
TT_GUID(CLSID_Printers_, 0x2227a280, 0x3aea, 0x1069, 0xa2, 0xde, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d);
TT_GUID(CLSID_Connections_, 0x7007acc7, 0x3202, 0x11d1, 0xaa, 0xd2, 0x00, 0x80, 0x5f, 0xc1, 0x27, 0x0e);
TT_GUID(CLSID_Libraries_, 0x031e4825, 0x7b94, 0x4dc3, 0xb1, 0x31, 0xe9, 0x46, 0xb4, 0x4c, 0x8d, 0xd5);
TT_GUID(CLSID_ShellDocObjView_, 0xe7e4bc40, 0xe76a, 0x11ce, 0xa9, 0xbb, 0x00, 0xaa, 0x00, 0x4a, 0xe8, 0x37);

TT_GUID(KF_RecycleBin_, 0xb7534046, 0x3ecb, 0x4c18, 0xbe, 0x4e, 0x64, 0xcd, 0x4c, 0xb7, 0xd6, 0xac);
TT_GUID(KF_Computer_, 0x0ac0837c, 0xbbf8, 0x452a, 0x85, 0x0d, 0x79, 0xd0, 0x8e, 0x66, 0x7c, 0xa7);
TT_GUID(KF_Printers_, 0x76fc4e2d, 0xd6ad, 0x4519, 0xa6, 0x63, 0x37, 0xbd, 0x56, 0x06, 0x81, 0x85);
TT_GUID(KF_ControlPanel_, 0x82a74aeb, 0xaeb4, 0x465c, 0xa0, 0x14, 0xd0, 0x97, 0xee, 0x34, 0x6d, 0x63);
TT_GUID(KF_Network_, 0xd20beec4, 0x5ca8, 0x4905, 0xae, 0x3b, 0xbf, 0x25, 0x1e, 0xa0, 0x9b, 0x53);
TT_GUID(KF_Internet_, 0x4d9f7874, 0x4e0c, 0x4904, 0x96, 0x7b, 0x40, 0xb0, 0xd2, 0x0c, 0x3e, 0x4b);
TT_GUID(KF_Connections_, 0x6f0cd92b, 0x2e97, 0x45d1, 0x88, 0xff, 0xb0, 0xd1, 0x86, 0xb8, 0xde, 0xdd);
TT_GUID(KF_UsersFiles_, 0xf3ce0f7c, 0x4901, 0x4acc, 0x86, 0x48, 0xd5, 0xd4, 0x4b, 0x04, 0xef, 0x8f);
TT_GUID(KF_Libraries_, 0xa302545d, 0xdeff, 0x464b, 0xab, 0xe8, 0x61, 0xc8, 0x64, 0x8d, 0x93, 0x9b);
TT_GUID(KF_Downloads_, 0x374de290, 0x123f, 0x4565, 0x91, 0x64, 0x39, 0xc4, 0x92, 0x5e, 0x46, 0x7b);
TT_GUID(KF_Documents_, 0xfdd39ad0, 0x238f, 0x46af, 0xad, 0xb4, 0x6c, 0x85, 0x48, 0x03, 0x69, 0xc7);

TT_GUID(IID_IFileSystemBindData_, 0x01e18d10, 0x4d8b, 0x11d2, 0x85, 0x5d, 0x00, 0x60, 0x08, 0x05, 0x93, 0x67);
TT_GUID(IID_IContextMenu_, 0x000214e4, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IContextMenu2_, 0x000214f4, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IContextMenu3_, 0xbcfce0a0, 0xec17, 0x11d0, 0x8d, 0x10, 0x00, 0xa0, 0xc9, 0x0f, 0x27, 0x19);
TT_GUID(IID_IShellView_, 0x000214e3, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

static_assert(sizeof(STRRET_s32) == (sizeof(void *) == 8 ? 272 : 264), "STRRET");

/* interfaces called on program objects: not in an anonymous namespace */
struct IBindCtx_s32 : tt::IUnknown {
    virtual HRESULT WINAPI RegisterObjectBound(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI RevokeObjectBound(tt::IUnknown *) = 0;
    virtual HRESULT WINAPI ReleaseBoundObjects() = 0;
    virtual HRESULT WINAPI SetBindOptions(void *) = 0;
    virtual HRESULT WINAPI GetBindOptions(void *) = 0;
    virtual HRESULT WINAPI GetRunningObjectTable(void **) = 0;
    virtual HRESULT WINAPI RegisterObjectParam(const WCHAR *, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI GetObjectParam(const WCHAR *, tt::IUnknown **) = 0;
};
struct IFileSystemBindData_s32 : tt::IUnknown {
    virtual HRESULT WINAPI SetFindData(const WIN32_FIND_DATAW_s32 *) = 0;
    virtual HRESULT WINAPI GetFindData(WIN32_FIND_DATAW_s32 *) = 0;
};

struct IShellIcon : tt::IUnknown {
    virtual HRESULT WINAPI GetIconOf(const void *pidl, UINT flags, int *pIconIndex) = 0;
};

struct EXTRASEARCH_s32 {
    GUID guidSearch;
    WCHAR wszFriendlyName[80];
    WCHAR wszUrl[2084];
};

struct IEnumExtraSearch : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, EXTRASEARCH_s32 *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumExtraSearch **ppenum) = 0;
};

struct IItemNameLimits : tt::IUnknown {
    virtual HRESULT WINAPI GetValidCharacters(WCHAR **validchars, WCHAR **invalidchars) = 0;
    virtual HRESULT WINAPI GetMaxLength(const WCHAR *name, int *max_length) = 0;
};

TT_GUID(IID_IShellIcon,        0x000214e5, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumExtraSearch,  0x0e700be1, 0x9db6, 0x11d1, 0xa1, 0xce, 0x00, 0xc0, 0x4f, 0xd7, 0x5d, 0x13);
TT_GUID(IID_IItemNameLimits,   0x1df0d7f1, 0xb267, 0x4d28, 0x8b, 0x10, 0x12, 0xe2, 0x32, 0x02, 0xa5, 0xc4);
TT_GUID(IID_IExtractIconW_sf,  0x000214fa, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IExtractIconA_sf,  0x000214eb, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

namespace tt_shell {

constexpr HRESULT HR_FILE_NOT_FOUND = (HRESULT)0x80070002, HR_CANCELLED = (HRESULT)0x800704C7;
constexpr DWORD NO_ATTRS = 0xFFFFFFFFu, A_DIR = 0x10;
enum : DWORD {
    SFGAO_CANCOPY = 1, SFGAO_CANMOVE = 2, SFGAO_CANLINK = 4, SFGAO_STORAGE = 8, SFGAO_CANRENAME = 0x10, SFGAO_CANDELETE = 0x20,
    SFGAO_HASPROPSHEET = 0x40, SFGAO_DROPTARGET = 0x100, SFGAO_LINK = 0x10000, SFGAO_READONLY = 0x40000,
    SFGAO_HIDDEN = 0x80000, SFGAO_STREAM = 0x400000, SFGAO_STORAGEANCESTOR = 0x800000, SFGAO_VALIDATE = 0x1000000, SFGAO_REMOVABLE = 0x2000000,
    SFGAO_FILESYSANCESTOR = 0x10000000, SFGAO_FOLDER = 0x20000000, SFGAO_FILESYSTEM = 0x40000000, SFGAO_HASSUBFOLDER = 0x80000000,
    SFGAO_CAPABILITYMASK = 0x177,
};
enum : DWORD { SHGDN_INFOLDER = 1, SHGDN_FORPARSING = 0x8000 };

/* ------------------------------------------------------------------ virtual folders */

struct Virtual {
    const GUID *clsid, *known; int csidl; const char16_t *name; DWORD attrs;
    const GUID *parent;     /* nullptr = directly on the desktop, else below these two */
    bool on_desktop;        /* listed by the desktop's EnumObjects */
};
static constexpr DWORD VIRT = SFGAO_CANLINK | SFGAO_FOLDER | SFGAO_HASPROPSHEET;
static const Virtual virtuals[] = {
    { &CLSID_MyComputer_, &KF_Computer_, 0x11, u"This PC", SFGAO_CANLINK | SFGAO_CANRENAME | SFGAO_CANDELETE | SFGAO_HASPROPSHEET |
      SFGAO_DROPTARGET | SFGAO_FILESYSANCESTOR | SFGAO_FOLDER | SFGAO_HASSUBFOLDER, nullptr, true },
    { &CLSID_RecycleBin_, &KF_RecycleBin_, 0x0A, u"Recycle Bin", VIRT | SFGAO_DROPTARGET, nullptr, true },
    { &CLSID_MyDocuments_, &KF_Documents_, 0x05, u"Documents", 0, nullptr, false },
    { &CLSID_UsersFiles_, &KF_UsersFiles_, -1, u"", 0, nullptr, false },
    { &CLSID_Libraries_, &KF_Libraries_, -1, u"Libraries", VIRT, nullptr, false },
    { &CLSID_Network_, &KF_Network_, 0x12, u"Network", VIRT | SFGAO_HASSUBFOLDER | SFGAO_FILESYSANCESTOR | SFGAO_DROPTARGET | SFGAO_CANRENAME, nullptr, false },
    { &CLSID_Internet_, &KF_Internet_, 0x01, u"Internet Explorer", SFGAO_CANLINK | SFGAO_HASPROPSHEET, nullptr, false },
    { &CLSID_ControlPanel_, &KF_ControlPanel_, 0x03, u"Control Panel", SFGAO_CANLINK | SFGAO_FOLDER | SFGAO_HASSUBFOLDER, nullptr, false },   /* a desktop item since Windows 7 */
    { &CLSID_Printers_, &KF_Printers_, 0x04, u"Printers", VIRT, &CLSID_ControlPanel_, false },
    { &CLSID_Connections_, &KF_Connections_, 0x31, u"Network Connections", VIRT, &CLSID_ControlPanel_, false },
};
static const Virtual *find_virtual(const GUID &g)
{
    for (const Virtual &v : virtuals) if (*v.clsid == g) return &v;
    return nullptr;
}

/* ------------------------------------------------------------------ the host side: files */

static DWORD file_attrs(const wstr &p)
{
    auto fn = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
    return fn && !p.empty() ? fn(p.c_str()) : NO_ATTRS;
}
static DWORD last_error()
{
    auto fn = TT_BUILTIN_FN("kernel32", GetLastError, DWORD);
    return fn ? fn() : 2;
}
static HRESULT last_hr()   /* for a missing folder on the way too: Windows looks up one component at a time */
{
    DWORD e = last_error();
    return e == 2 || e == 3 || !e ? HR_FILE_NOT_FOUND : (HRESULT)(0x80070000u | (e & 0xFFFF));
}
static wstr csidl_path(int csidl)
{
    static const struct { int csidl; GUID id; } kmap[] = {
        { 0x02, { 0xA77F5D77, 0x2E2B, 0x44C3, { 0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51 } } },
        { 0x05, { 0xFDD39AD0, 0x238F, 0x46AF, { 0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7 } } },
        { 0x06, { 0x1777F761, 0x68AD, 0x4D8A, { 0x87, 0xBD, 0x30, 0xB7, 0x59, 0xFA, 0x33, 0xDD } } },
        { 0x07, { 0xB97D20BB, 0xF46A, 0x4C97, { 0xBA, 0x10, 0x5E, 0x36, 0x08, 0x43, 0x08, 0x54 } } },
        { 0x08, { 0xAE50C081, 0xEBD2, 0x438A, { 0x86, 0x55, 0x8A, 0x09, 0x2E, 0x34, 0x98, 0x7A } } },
        { 0x09, { 0x8983036C, 0x27C0, 0x404B, { 0x8F, 0x08, 0x10, 0x2D, 0x10, 0xDC, 0xFD, 0x74 } } },
        { 0x0B, { 0x625B53C3, 0xAB48, 0x4EC1, { 0xBA, 0x1F, 0xA1, 0xEF, 0x41, 0x46, 0xFC, 0x19 } } },
        { 0x0D, { 0x4BD8D571, 0x6D19, 0x48D3, { 0xBE, 0x97, 0x42, 0x22, 0x20, 0x08, 0x0E, 0x43 } } },
        { 0x0E, { 0x18989B1D, 0x99B5, 0x455B, { 0x84, 0x1C, 0xAB, 0x7C, 0x74, 0xE4, 0xDD, 0xFC } } },
        { 0x10, { 0xB4BFCC3A, 0xDB2C, 0x424C, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } } },
        { 0x13, { 0xC5ABBF53, 0xE17F, 0x4121, { 0x89, 0x00, 0x86, 0x62, 0x6F, 0xC2, 0xC9, 0x73 } } },
        { 0x14, { 0xFD228CB7, 0xAE11, 0x4AE3, { 0x86, 0x4C, 0x16, 0xF3, 0x91, 0x0A, 0xB8, 0xFE } } },
        { 0x15, { 0xA63293E8, 0x664E, 0x48DB, { 0xA0, 0x79, 0xDF, 0x75, 0x9E, 0x05, 0x09, 0xF7 } } },
        { 0x16, { 0xA4115719, 0xD62E, 0x491D, { 0xAA, 0x7C, 0xE7, 0x4B, 0x8B, 0xE3, 0xB0, 0x67 } } },
        { 0x17, { 0x0139D44E, 0x6AFE, 0x49F2, { 0x86, 0x90, 0x3D, 0xAF, 0xCA, 0xE6, 0xFF, 0xB8 } } },
        { 0x18, { 0x82A5EA35, 0xD9CD, 0x47C5, { 0x96, 0x29, 0xE1, 0x5D, 0x2F, 0x71, 0x4E, 0x6E } } },
        { 0x19, { 0xC4AA340D, 0xF20F, 0x4863, { 0xAF, 0xEF, 0xF8, 0x7E, 0xF2, 0xE6, 0xBA, 0x25 } } },
        { 0x1A, { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } } },
        { 0x1B, { 0x9274BD8D, 0xCFD1, 0x41C3, { 0xB3, 0x5E, 0xB1, 0x3F, 0x55, 0xA7, 0x58, 0xF4 } } },
        { 0x1C, { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } } },
        { 0x20, { 0x352481E8, 0x33BE, 0x4251, { 0xBA, 0x85, 0x60, 0x07, 0xCA, 0xED, 0xCF, 0x9D } } },
        { 0x21, { 0x2B0F765D, 0xC0E9, 0x4171, { 0x90, 0x8E, 0x08, 0xA6, 0x11, 0xB8, 0x4F, 0xF6 } } },
        { 0x22, { 0xD9DC8A3B, 0xB784, 0x432E, { 0xA7, 0x81, 0x5A, 0x11, 0x30, 0xA7, 0x59, 0x63 } } },
        { 0x23, { 0x62AB5D82, 0xFDC1, 0x4DC3, { 0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97 } } },
        { 0x24, { 0xF38BF404, 0x1D43, 0x42F2, { 0x93, 0x05, 0x67, 0xDE, 0x0B, 0x28, 0xFC, 0x23 } } },
        { 0x25, { 0x1AC14E77, 0x02E7, 0x4E5D, { 0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7 } } },
        { 0x26, { 0x905E63B6, 0xC1BF, 0x494E, { 0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A } } },
        { 0x27, { 0x33E28130, 0x4E1E, 0x4676, { 0x83, 0x5A, 0x98, 0x39, 0x5C, 0x3B, 0xC3, 0xBB } } },
        { 0x28, { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } } },
        { 0x2A, { 0x7C5A40EF, 0xA0FB, 0x4BFC, { 0x87, 0x4A, 0xC0, 0xF2, 0xE0, 0xB9, 0xFA, 0x8E } } },
        { 0x2B, { 0xF7F1ED05, 0x9F6D, 0x47A2, { 0xAA, 0xAE, 0x29, 0xD3, 0x17, 0xC6, 0xF0, 0x66 } } },
        { 0x2C, { 0xDE974D24, 0xD9C6, 0x4D3E, { 0xBF, 0x91, 0xF4, 0x45, 0x51, 0x20, 0xB9, 0x17 } } },
        { 0x2D, { 0xB94237E7, 0x57AC, 0x4347, { 0x91, 0x51, 0xB0, 0x8C, 0x6C, 0x32, 0xD1, 0xF7 } } },
        { 0x2E, { 0xED4824AF, 0xDCE4, 0x45A8, { 0x81, 0xE2, 0xFC, 0x79, 0x65, 0x08, 0x36, 0x34 } } },
        { 0x2F, { 0xD0384E7D, 0xBAC3, 0x4797, { 0x8F, 0x14, 0xCB, 0xA2, 0x29, 0xB3, 0x92, 0xB5 } } },
        { 0x30, { 0x724EF170, 0xA42D, 0x4FEF, { 0x9F, 0x26, 0xB6, 0x0E, 0x84, 0x6F, 0xBA, 0x4F } } },
        { 0x35, { 0x3214FAB5, 0x9757, 0x4298, { 0xBB, 0x61, 0x92, 0xA9, 0xDE, 0xAA, 0x44, 0xFF } } },
        { 0x36, { 0xB6EBFB86, 0x6907, 0x413C, { 0x9A, 0xF7, 0x4F, 0xC2, 0xAB, 0xF0, 0x7C, 0xC5 } } },
        { 0x37, { 0x2400183A, 0x6185, 0x49FB, { 0xA2, 0xD8, 0x4A, 0x39, 0x2A, 0x60, 0x2B, 0xA3 } } },
    };
    int base = csidl & 0xFF;
    wstr p;
    for (const auto &k : kmap) {
        if (k.csidl != base) continue;
        auto gkf = TT_BUILTIN_FN("shell32", SHGetKnownFolderPath, HRESULT, const GUID *, DWORD, HANDLE, WCHAR **);
        WCHAR *kp = nullptr;
        DWORD kf = ((csidl & 0x8000) ? 0x8000u : 0u) | 0x4000u /* KF_FLAG_DONT_VERIFY */;
        if (gkf && gkf(&k.id, kf, nullptr, &kp) == S_OK && kp) {
            p = kp;
            tt_CoTaskMemFree(kp);
        }
        break;
    }
    if (p.empty()) {
        auto fn = TT_BUILTIN_FN("shell32", SHGetFolderPathW, HRESULT, HWND, int, HANDLE, DWORD, WCHAR *);
        WCHAR buf[MAX_PATH] = {};
        if (fn && fn(nullptr, csidl, nullptr, 0, buf) == S_OK) p = buf;
    }
    while (p.size() > 3 && p.back() == u'\\') p.pop_back();   /* a redirected folder may be stored with one */
    return p;
}
static wstr desktop_dir() { return csidl_path(0x10); }
static wstr full_path(const wstr &p)
{
    auto fn = TT_BUILTIN_FN("kernel32", GetFullPathNameW, DWORD, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    if (!fn) return p;
    WCHAR sbuf[512];
    DWORD n = fn(p.c_str(), 512, sbuf, nullptr);
    if (n > 0 && n < 512) return wstr(sbuf, n);
    for (int tries = 0; tries < 4 && n >= 512 && n < UINT32_MAX; tries++) {
        DWORD cap = n + 1;
        std::unique_ptr<WCHAR[]> heap(new (std::nothrow) WCHAR[cap]);
        if (!heap) return p;
        n = fn(p.c_str(), cap, heap.get(), nullptr);
        if (n > 0 && n < cap) return wstr(heap.get(), n);
    }
    return p;
}
static wstr join(const wstr &dir, const wstr &name)
{
    wstr r = dir;
    if (!r.empty() && r.back() != u'\\') r += u'\\';
    return r + name;
}
static wstr base_name(const wstr &p)
{
    size_t i = p.find_last_of(u'\\');
    return i == wstr::npos ? p : p.substr(i + 1);
}
/* one path component. An ID list must not walk out of its folder, and a host name that ends in a dot or a space is
 * another file as a Win32 path ("x." is x, "..." the folder itself) */
static bool windows_name(const wstr &n)
{
    return !n.empty() && n.back() != u'.' && n.back() != u' ' && n.find_first_of(W(u"\\/")) == wstr::npos;
}
/* FindFirstFile over "dir\*" until fn returns false; false = there is no such folder */
template <class F> static bool each_file(const wstr &dir, F fn)
{
    auto first = TT_BUILTIN_FN("kernel32", FindFirstFileW, HANDLE, const WCHAR *, WIN32_FIND_DATAW_s32 *);
    auto next = TT_BUILTIN_FN("kernel32", FindNextFileW, BOOL, HANDLE, WIN32_FIND_DATAW_s32 *);
    auto close = TT_BUILTIN_FN("kernel32", FindClose, BOOL, HANDLE);
    if (!first || !next || !close || dir.empty()) return false;
    WIN32_FIND_DATAW_s32 fd = {};
    HANDLE h = first(join(dir, W(u"*")).c_str(), &fd);
    if (h == (HANDLE)(intptr_t)-1) return last_error() == 2;   /* an empty root */
    do {
        fd.cFileName[259] = 0;
        wstr n(fd.cFileName);
        if (windows_name(n) && !fn(n, fd)) break;
    } while (next(h, &fd));
    close(h);
    return true;
}
static bool is_drive(const wstr &p)
{
    return p.size() >= 2 && p[1] == u':' && (p[0] | 0x20) >= u'a' && (p[0] | 0x20) <= u'z';
}
static wstr drive_root(wstr p)   /* "C:" names the drive here, not its current directory */
{
    if (p.size() == 2 && is_drive(p)) p += u'\\';
    return p;
}
static bool is_unc(const wstr &p) { return p.size() > 2 && p[0] == u'\\' && p[1] == u'\\' && p[2] != u'\\'; }

static int icmp(const wstr &a, const wstr &b)
{
    size_t n = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; i++) {
        WCHAR x = tt_downcase16_hot((WCHAR)a[i]), y = tt_downcase16_hot((WCHAR)b[i]);
        if (x != y) return x < y ? -1 : 1;
    }
    return a.size() < b.size() ? -1 : a.size() > b.size();
}

static bool starts(const wstr &s, const char16_t *prefix)
{
    size_t n = std::char_traits<char16_t>::length(prefix);
    return s.size() >= n && !icmp(s.substr(0, n), W(prefix));
}

/* "scheme:..."; one letter is a drive */
static bool is_url(const wstr &p)
{
    size_t n = 0;
    while (n < p.size() && (((p[n] | 0x20) >= u'a' && (p[n] | 0x20) <= u'z') || (n && (p[n] == u'+' || p[n] == u'-' || p[n] == u'.' || (p[n] >= u'0' && p[n] <= u'9'))))) n++;
    return n > 1 && n < p.size() && p[n] == u':' && p.size() < 0x7000;
}

bool Loc::fs_path(wstr &out) const
{
    if (kind == Ns::Desktop) out = desktop_dir();
    else if (kind == Ns::Fs) out = path;
    else return false;
    return !out.empty();
}

/* ------------------------------------------------------------------ items */

struct Item {
    enum Type { Other, Reg, Drive, File, Share, Url } type = Other;
    GUID guid = {};
    wstr name;          /* Drive: "C:\", File: the name, Share: "\\server\share", Url: the URL */
    bool dir = false;
};
/* the item at p: measured, so its cb bytes are there */
static Item decode(const uint8_t *p)
{
    Item it;
    uint16_t cb;
    memcpy(&cb, p, 2);
    if (cb < 4) return it;
    uint8_t t = p[2];
    if ((t == 0x1F || t == 0x2E) && cb >= 20) { it.type = Item::Reg; memcpy(&it.guid, p + 4, 16); }
    else if (t == 0x71 && cb >= 30) { it.type = Item::Reg; memcpy(&it.guid, p + 14, 16); }
    else if ((t & 0x70) == 0x20 && cb >= 6 && p[4] == ':' && (p[3] | 0x20) >= 'a' && (p[3] | 0x20) <= 'z') {
        it.type = Item::Drive;
        it.dir = true;
        const WCHAR n[] = { (WCHAR)(p[3] & ~0x20), u':', u'\\' };
        it.name.assign(n, 3);
    } else if ((t & 0x70) == 0x30) {
        it.name = tt_lnk_item_name(p, cb);
        if (windows_name(it.name)) it.type = Item::File;
        it.dir = (t & 1) != 0;
    } else if (t == 0xC3 && cb >= 8) {
        for (size_t i = 6; i + 1 < cb; i += 2) { WCHAR c; memcpy(&c, p + i, 2); if (!c) break; it.name += c; }
        if (is_unc(it.name)) it.type = Item::Share;
        it.dir = true;
    } else if (t == 0x61 && cb >= 8 && (p[3] & 0x80)) {   /* a Unicode URL after a block of data */
        uint16_t skip;
        memcpy(&skip, p + 4, 2);
        for (size_t i = 6 + (size_t)skip; i + 1 < cb; i += 2) { WCHAR c; memcpy(&c, p + i, 2); if (!c) break; it.name += c; }
        if (!it.name.empty()) it.type = Item::Url;
    }
    return it;
}
static void put_reg(Pidl &b, const GUID &g, uint8_t type)
{
    size_t at = b.size();
    b.resize(at + (type == 0x71 ? 30 : 20), 0);
    b[at] = (uint8_t)(b.size() - at);
    b[at + 2] = type;
    if (type == 0x1F) b[at + 3] = 0x50;
    if (type >= 0x70) b[at + 3] = 0x80;
    memcpy(&b[b.size() - 16], &g, 16);
}
static bool put_url(Pidl &b, const wstr &url)
{
    if (url.size() > 0x7FF8u) return false;   /* 16-bit SHITEMID cb wire limit */
    size_t at = b.size(), cb = 6 + (url.size() + 1) * 2, need = 0;
    if (cb > 0xFFFFu || !tt::checked_add(at, cb, &need) || !tt::try_vec_grow(b, need)) return false;
    b.resize(need, 0);
    b[at] = (uint8_t)cb; b[at + 1] = (uint8_t)(cb >> 8); b[at + 2] = 0x61; b[at + 3] = 0x80;
    memcpy(&b[at + 6], url.data(), url.size() * 2);
    return true;
}
static void put_end(Pidl &b) { b.push_back(0); b.push_back(0); }
static void put_virtual(Pidl &b, const Virtual &v)
{
    const Virtual *up = v.parent ? find_virtual(*v.parent) : nullptr;
    if (up) put_virtual(b, *up);
    put_reg(b, *v.clsid, !up ? 0x1F : *v.parent == CLSID_MyComputer_ ? 0x2E : 0x71);   /* as parse_below names them */
}

size_t pidl_size(const void *pidl, size_t max)
{
    const uint8_t *p = (const uint8_t *)pidl;
    if (!p) return 0;
    uintptr_t ok = 0;   /* the memory up to here was readable: one probe per page */
    auto readable = [&ok](const uint8_t *a, size_t n) {
        uintptr_t end = (uintptr_t)a + n;
        if (end <= ok && end >= (uintptr_t)a) return true;
        if (!can_read(a, n)) return false;
        ok = ((end - 1) | 4095) + 1;
        return true;
    };
    for (size_t off = 0; off <= max && max - off >= 2;) {
        uint16_t cb = 0;
        if (!readable(p + off, 2) || !tt_peek_copy(&cb, p + off, 2)) return 0;
        if (!cb) return off + 2;
        size_t next = 0, with_term = 0;
        if (cb < 2 || !tt::checked_add(off, (size_t)cb, &next) ||
            !tt::checked_add(next, (size_t)2, &with_term) || with_term > max ||
            !readable(p + off, cb))
            return 0;
        off = next;
    }
    return 0;
}
Pidl pidl_copy(const void *pidl)
{
    const uint8_t *p = (const uint8_t *)pidl;
    if (!p) return Pidl();
    Pidl out;
    uintptr_t ok = 0;
    auto readable = [&ok](const uint8_t *a, size_t n) {
        uintptr_t end = (uintptr_t)a + n;
        if (end <= ok && end >= (uintptr_t)a) return true;
        if (!can_read(a, n)) return false;
        ok = ((end - 1) | 4095) + 1;
        return true;
    };
    for (size_t off = 0;;) {
        uint16_t cb = 0;
        if (!readable(p + off, 2) || !tt_peek_copy(&cb, p + off, 2)) return Pidl();
        if (!cb) {
            size_t term_sz = 0;
            if (!tt::checked_add(out.size(), (size_t)2, &term_sz) || !tt::try_vec_grow(out, term_sz))
                return Pidl();
            out.push_back(0);
            out.push_back(0);
            return out;
        }
        size_t next = 0, with_term = 0;
        if (cb < 2 || !tt::checked_add(off, (size_t)cb, &next) ||
            !tt::checked_add(next, (size_t)2, &with_term) ||
            !readable(p + off, cb))
            return Pidl();
        size_t at = out.size(), grow = 0;
        if (!tt::checked_add(at, (size_t)cb, &grow) || !tt::try_vec_grow(out, grow))
            return Pidl();
        out.resize(grow);
        if (!tt_peek_copy(&out[at], p + off, cb)) return Pidl();
        /* Stamp validated cb so concurrent guest writes cannot corrupt snapshot item framing. */
        memcpy(&out[at], &cb, 2);
        off = next;
    }
}
void *pidl_dup(const Pidl &p)
{
    if (p.size() < 2) return nullptr;
    void *r = tt_CoTaskMemAlloc(p.size());
    if (r) memcpy(r, p.data(), p.size());
    return r;
}
Pidl pidl_concat(const Pidl &a, const void *rel)
{
    Pidl b = pidl_copy(rel);
    if (a.size() < 2 || b.empty()) return Pidl();
    size_t want = 0;
    if (!tt::checked_add(a.size() - 2, b.size(), &want) || !tt::try_vec_grow(b, want)) return Pidl();
    b.insert(b.begin(), a.begin(), a.end() - 2);
    return b;
}
Pidl pidl_desktop() { return Pidl(2, 0); }

static Pidl pidl_for_virtual(const GUID &g)
{
    Pidl b;
    if (const Virtual *v = find_virtual(g)) put_virtual(b, *v);
    else put_reg(b, g, 0x1F);
    put_end(b);
    return b;
}
static Pidl file_item(const wstr &name, bool dir, DWORD size, uint64_t wtime)
{
    Pidl b = tt_lnk_file_item(name, dir, size, wtime);
    put_end(b);
    return b;
}
static Pidl file_item(const WIN32_FIND_DATAW_s32 &fd)
{
    return file_item(fd.cFileName, fd.dwFileAttributes & A_DIR, fd.nFileSizeLow,
                     (uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32 | fd.ftLastWriteTime.dwLowDateTime);
}

/* found: what is there, nullptr = it need not exist */
static Pidl path_list(const wstr &given, int dir, bool *found)
{
    wstr p = given;
    if (starts(p, u"\\\\?\\UNC\\")) p.erase(2, 6);
    else if (starts(p, u"\\\\?\\")) p.erase(0, 4);
    for (WCHAR &c : p) if (c == u'/') c = u'\\';
    p = drive_root(p);
    if (found) *found = false;
    if (p.empty()) return Pidl();
    DWORD size = 0;
    uint64_t wtime = 0;
    if (dir < 0) {
        struct { DWORD attrs; FILETIME_s32 c, a, w; DWORD hi, lo; } fa = {};
        auto fn = TT_BUILTIN_FN("kernel32", GetFileAttributesExW, BOOL, const WCHAR *, int, void *);
        dir = 0;
        if (fn && fn(p.c_str(), 0, &fa)) {
            if (found) *found = true;
            dir = (fa.attrs & A_DIR) != 0;
            size = fa.lo;
            wtime = (uint64_t)fa.w.dwHighDateTime << 32 | fa.w.dwLowDateTime;
        }
    }
    if (is_drive(p)) return tt_lnk_path_idlist(p, dir, size, wtime);
    if (!is_unc(p)) return Pidl();
    /* \\server\share\... */
    Pidl b;
    put_reg(b, CLSID_Network_, 0x1F);
    size_t e = p.find(u'\\', 2);
    if (e != wstr::npos) e = p.find(u'\\', e + 1);
    wstr share = p.substr(0, e);
    if (share.size() > 0x7FF8u) return Pidl();   /* 16-bit SHITEMID cb wire limit */
    size_t at = b.size(), cb = 6 + (share.size() + 1) * 2;
    if (cb > 0xFFFFu || at + cb + 2 > 0xFFFFu) return Pidl();
    b.resize(at + cb, 0);
    b[at] = (uint8_t)cb; b[at + 1] = (uint8_t)(cb >> 8); b[at + 2] = 0xC3; b[at + 3] = 1;
    memcpy(&b[at + 6], share.data(), share.size() * 2);
    while (e != wstr::npos && ++e < p.size()) {
        size_t n = p.find(u'\\', e);
        if (n != e) {
            bool last = n == wstr::npos || n + 1 >= p.size();
            wstr seg = p.substr(e, n == wstr::npos ? n : n - e);
            if (seg.size() > 0x7FF0u) return Pidl();
            Pidl f = tt_lnk_file_item(seg, last ? dir : true, last ? size : 0, last ? wtime : 0);
            if (f.empty() || b.size() + f.size() + 2 > 0xFFFFu) return Pidl();
            b.insert(b.end(), f.begin(), f.end());
        }
        e = n;
    }
    put_end(b);
    return b;
}
Pidl pidl_for_path(const wstr &path, int dir) { return path_list(path, dir, nullptr); }
bool pidl_for_csidl(int csidl, Pidl &out)
{
    if (csidl == 0) { out = pidl_desktop(); return true; }
    for (const Virtual &v : virtuals)
        if (v.csidl == csidl) { out = pidl_for_virtual(*v.clsid); return true; }
    return false;
}
bool pidl_for_known(const GUID &id, Pidl &out)
{
    for (const Virtual &v : virtuals)
        if (*v.known == id) { out = pidl_for_virtual(*v.clsid); return true; }
    return false;
}
/* SHGetKnownFolderPath: a virtual known folder has no file-system path */
extern "C" bool tt_shell_known_is_virtual(const GUID *id)
{
    for (const Virtual &v : virtuals) if (*v.known == *id) return true;
    return false;
}

static int item_compare(const uint8_t *a, const uint8_t *b)
{
    uint16_t ca, cb;
    memcpy(&ca, a, 2); memcpy(&cb, b, 2);
    if (ca == cb && !memcmp(a, b, ca)) return 0;
    Item x = decode(a), y = decode(b);
    if (x.type != y.type) return x.type < y.type ? -1 : 1;
    switch (x.type) {
    case Item::Reg: return memcmp(&x.guid, &y.guid, 16);
    case Item::File:
        if (x.dir != y.dir) return x.dir ? -1 : 1;   /* folders first */
        return icmp(x.name, y.name);
    case Item::Drive: case Item::Share: case Item::Url: return icmp(x.name, y.name);
    case Item::Other: break;
    }
    int r = memcmp(a, b, ca < cb ? ca : cb);
    return r ? r : ca < cb ? -1 : 1;
}
bool item_equal(const uint8_t *a, const uint8_t *b) { return item_compare(a, b) == 0; }

static wstr guid_text(const GUID &g)
{
    auto fn = TT_BUILTIN_FN("ole32", StringFromGUID2, int, const GUID *, WCHAR *, int);
    WCHAR b[40] = {};
    if (fn) fn(&g, b, 40);
    return wstr(W(u"::")) + b;
}

static void step(Loc &l, const Item &it)
{
    l.file = it.type == Item::File;
    switch (it.type) {
    case Item::Reg:
        l.parse = (l.kind == Ns::Desktop ? wstr() : l.parse + W(u"\\")) + guid_text(it.guid);
        l.guid = it.guid;
        l.kind = it.guid == CLSID_MyComputer_ ? Ns::Computer : Ns::Virtual;
        l.path = it.guid == CLSID_MyDocuments_ ? csidl_path(5) : it.guid == CLSID_UsersFiles_ ? csidl_path(0x28) : wstr();
        if (!l.path.empty()) l.kind = Ns::Fs;
        l.dir = true;
        return;
    case Item::File: {
        wstr d;
        if (!l.fs_path(d)) {
            if (l.kind == Ns::Virtual && l.guid == CLSID_ControlPanel_) d = csidl_path(0x25 /* CSIDL_SYSTEM */);
            if (d.empty()) break;
        }
        l.kind = Ns::Fs; l.path = join(d, it.name); l.dir = it.dir;
        return;
    }
    case Item::Drive: case Item::Share:
        if (l.kind != Ns::Desktop && (it.type == Item::Drive ? l.kind != Ns::Computer : l.guid != CLSID_Network_)) break;
        l.kind = Ns::Fs; l.path = it.name; l.dir = true;
        return;
    case Item::Url:
        if (l.kind != Ns::Desktop) break;
        l.kind = Ns::Virtual; l.guid = CLSID_Internet_; l.parse = it.name; l.dir = false;
        return;
    case Item::Other: break;
    }
    l.kind = Ns::Invalid;
}
static Loc walk_buf(Loc l, const uint8_t *p, size_t n)
{
    if (n < 2) { l.kind = Ns::Invalid; return l; }
    for (size_t off = 0; off + 2 < n && l.kind != Ns::Invalid;) {
        uint16_t cb;
        memcpy(&cb, p + off, 2);
        if (cb < 2 || cb > n - off) { l.kind = Ns::Invalid; break; }
        step(l, decode(p + off));
        off += cb;
    }
    return l;
}
Loc walk(Loc l, const void *pidl)
{
    Pidl snap = pidl_copy(pidl);
    return walk_buf(std::move(l), snap.data(), snap.size());
}

static const uint8_t *last_item_buf(const uint8_t *p, size_t n)
{
    const uint8_t *last = nullptr;
    for (size_t off = 0; off + 2 < n;) {
        uint16_t cb;
        memcpy(&cb, p + off, 2);
        if (cb < 2 || cb > n - off) return nullptr;
        last = p + off;
        off += cb;
    }
    return last;
}

wstr last_name(const Loc &l, const void *pidl, DWORD shgdn)
{
    Pidl snap = pidl_copy(pidl);
    const uint8_t *last = last_item_buf(snap.data(), snap.size());
    Item it = last ? decode(last) : Item();
    if ((shgdn & (SHGDN_FORPARSING | 0x4000 /* SHGDN_FORADDRESSBAR */)) == (SHGDN_FORPARSING | 0x4000) && it.type == Item::Reg)
        shgdn = SHGDN_INFOLDER;
    if (shgdn & SHGDN_FORPARSING) {
        if ((shgdn & SHGDN_INFOLDER) && it.type == Item::File) return it.name;
        if ((shgdn & SHGDN_INFOLDER) && it.type == Item::Reg) return guid_text(it.guid);
        wstr p;
        return l.fs_path(p) ? p : l.parse;
    }
    if (!last) return W(u"Desktop");
    switch (it.type) {
    case Item::Reg: {
        const Virtual *v = find_virtual(it.guid);
        return it.guid == CLSID_UsersFiles_ ? base_name(l.path) : v ? wstr(W(v->name)) : guid_text(it.guid);
    }
    case Item::Drive: return wstr(W(u"Local Disk (")) + it.name.substr(0, 2) + W(u")");
    case Item::Share: return it.name;
    default:
        if (l.kind == Ns::Fs && l.dir && !l.path.empty()) {
            DWORD fa = file_attrs(l.path);
            if (fa != NO_ATTRS && (fa & (1 /* FILE_ATTRIBUTE_READONLY */ | 4 /* FILE_ATTRIBUTE_SYSTEM */))) {
                wstr ini = join(l.path, W(u"desktop.ini"));
                auto gpps = TT_BUILTIN_FN("kernel32", GetPrivateProfileStringW, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *);
                auto lis  = TT_BUILTIN_FN("shlwapi", SHLoadIndirectString, HRESULT, const WCHAR *, WCHAR *, UINT, void **);
                if (gpps) {
                    std::vector<WCHAR> raw;
                    DWORD got = 0;
                    for (size_t cap = 512; cap <= UINT32_MAX / 2u; cap *= 2u) {
                        if (!tt::try_vec_grow(raw, cap)) { got = 0; break; }
                        raw.assign(cap, 0);
                        got = gpps(W(u".ShellClassInfo"), W(u"LocalizedResourceName"), W(u""), raw.data(), (DWORD)cap, ini.c_str());
                        if (got < cap - 1u) break;
                    }
                    if (got > 0 && raw[0]) {
                        if (lis) {
                            std::vector<WCHAR> res;
                            size_t rcap = (size_t)got + 1u;
                            if (rcap < 512u) rcap = 512u;
                            size_t prev_len = 0;
                            for (; rcap <= UINT32_MAX / 2u; rcap *= 2u) {
                                if (!tt::try_vec_grow(res, rcap)) break;
                                res.assign(rcap, 0);
                                HRESULT lhr = lis(raw.data(), res.data(), (UINT)rcap, nullptr);
                                if (lhr == (HRESULT)0x8007007Au /* ERROR_INSUFFICIENT_BUFFER */) continue;
                                if (lhr != S_OK || !res[0]) break;
                                size_t rlen = tt_wcslen(res.data());
                                if (rlen < rcap - 1u || rlen == prev_len) return wstr(res.data(), rlen);
                                prev_len = rlen;
                            }
                        }
                        if (raw[0] != u'@') return wstr(raw.data(), got);
                    }
                }
            }
        }
        return it.name;
    }
}

HRESULT display_name(const void *abs, DWORD sigdn, wstr &out)
{
    Loc l = walk(Loc(), abs);
    if (l.kind == Ns::Invalid) return E_INVALIDARG;
    switch (sigdn) {
    case 0x80058000: /* SIGDN_FILESYSPATH */
        return l.fs_path(out) ? S_OK : E_INVALIDARG;
    case 0x80068000: { /* SIGDN_URL */
        wstr p;
        if (!l.fs_path(p)) {
            if (!is_url(l.parse)) return E_NOTIMPL;
            out = l.parse;
            return S_OK;
        }
        auto fn = TT_BUILTIN_FN("shlwapi", UrlCreateFromPathW, HRESULT, const WCHAR *, WCHAR *, DWORD *, DWORD);
        std::vector<WCHAR> b(p.size() * 3 + 32);
        DWORD n = (DWORD)b.size();
        HRESULT hr = fn ? fn(p.c_str(), b.data(), &n, 0) : E_FAIL;
        if (hr < 0) return hr;
        out = b.data();
        return S_OK;
    }
    default:
        out = last_name(l, abs, sigdn & 0xFFFF);
        if ((sigdn & 0xFFFF) == 0x1001 && l.kind == Ns::Fs) out = last_name(l, abs, SHGDN_FORPARSING | SHGDN_INFOLDER);
        return S_OK;
    }
}

DWORD attributes(const Loc &l, DWORD wanted)
{
    switch (l.kind) {
    case Ns::Desktop:
        return SFGAO_STORAGE | SFGAO_HASPROPSHEET | SFGAO_STORAGEANCESTOR | SFGAO_FILESYSANCESTOR | SFGAO_FOLDER | SFGAO_FILESYSTEM | SFGAO_HASSUBFOLDER;
    case Ns::Computer: return find_virtual(CLSID_MyComputer_)->attrs;
    case Ns::Virtual: {
        const Virtual *v = find_virtual(l.guid);
        return v ? v->attrs : VIRT;
    }
    case Ns::Invalid: return 0;
    case Ns::Fs: break;
    }
    DWORD fa = file_attrs(l.path);
    if (fa == NO_ATTRS) fa = l.dir ? A_DIR : 0;
    DWORD a = SFGAO_CAPABILITYMASK | SFGAO_FILESYSTEM;
    /* a drive, a share and a folder with an item of its own (Documents) are not moved or deleted through it */
    if (!l.file) a &= ~(SFGAO_CANMOVE | SFGAO_CANDELETE | (l.path.size() > 3 ? (DWORD)SFGAO_CANRENAME : 0));
    if (fa & 1) a |= SFGAO_READONLY;
    if (fa & 2) a |= SFGAO_HIDDEN;
    if (fa & A_DIR) {
        a |= SFGAO_STORAGE | SFGAO_STORAGEANCESTOR | SFGAO_FOLDER | SFGAO_FILESYSANCESTOR;
        if (l.path.size() == 3) {   /* a drive */
            a |= SFGAO_HASSUBFOLDER;
            auto type = TT_BUILTIN_FN("kernel32", GetDriveTypeW, UINT, const WCHAR *);
            UINT t = type ? type(l.path.c_str()) : 0;
            if (t == 2 /* DRIVE_REMOVABLE */ || t == 5 /* DRIVE_CDROM */) a |= SFGAO_REMOVABLE;
        } else if (wanted & SFGAO_HASSUBFOLDER)
            each_file(l.path, [&](const wstr &, const WIN32_FIND_DATAW_s32 &fd) {
                if ((fd.dwFileAttributes & (A_DIR | 2)) == A_DIR) a |= SFGAO_HASSUBFOLDER;
                return !(a & SFGAO_HASSUBFOLDER);
            });
    } else {
        a |= SFGAO_STREAM;
        if (l.path.size() > 4 && !icmp(l.path.substr(l.path.size() - 4), W(u".lnk"))) a |= SFGAO_LINK;
    }
    return a;
}

/* what GetAttributesOf / ParseDisplayName answer for the bits asked: nothing for nothing, and for items that have (or
 * could have) a bit asked for, also the cheap ones nobody asked about */
static DWORD answer(const Loc &l, DWORD asked)
{
    DWORD a = attributes(l, asked);
    if (!asked) return 0;
    if (l.kind == Ns::Computer) return a;
    if (l.kind != Ns::Fs) return a & asked;
    if (!l.file && l.path.size() > 3) return a & asked;
    if (!(asked & (a | SFGAO_LINK | SFGAO_READONLY | SFGAO_STREAM))) return 0;
    if (asked & (SFGAO_CANDELETE | SFGAO_CANMOVE)) asked |= SFGAO_CANDELETE | SFGAO_CANMOVE;
    return a & (asked | SFGAO_CANCOPY | SFGAO_CANLINK | SFGAO_STORAGE | SFGAO_HASPROPSHEET | SFGAO_DROPTARGET | SFGAO_STORAGEANCESTOR |
                SFGAO_FILESYSANCESTOR | SFGAO_FOLDER | SFGAO_FILESYSTEM | SFGAO_STREAM);
}

/* ------------------------------------------------------------------ parsing names */

static bool bind_find_data(void *pbc, WIN32_FIND_DATAW_s32 &fd)
{
    auto *bc = (IBindCtx_s32 *)pbc;
    if (!bc || !tt_probe_com_slots(bc, { 10 }, false)) return false;
    tt::CallRefs refs;
    static const char16_t kBindKey[] = u"File System Bind Data";
    WCHAR *gkey = static_cast<WCHAR *>(tt_heap_alloc(sizeof kBindKey, false));
    if (!gkey) return false;
    memcpy(gkey, kBindKey, sizeof kBindKey);
    refs.hold(gkey, tt_heap_free);
    tt::IUnknown *u = nullptr;
    HRESULT ghr;
    { tt::AppCall app; ghr = bc->GetObjectParam(gkey, &u); }
    refs.undo(gkey);
    if (ghr < 0 || !u) return false;
    refs.hold(u, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
    IFileSystemBindData_s32 *d = nullptr;
    if (tt_probe_com_slots(u, { 0 }, false)) {
        GUID *giid = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
        if (!giid) return false;
        *giid = IID_IFileSystemBindData_;
        refs.hold(giid, tt_heap_free);
        { tt::AppCall app; u->QueryInterface(*giid, (void **)&d); }
        refs.undo(giid);
    }
    if (d) refs.hold(d, [](void *x) { tt::com_release_safe(static_cast<IFileSystemBindData_s32 *>(x)); });
    refs.undo(u);
    if (!d || !tt_probe_com_slots(d, { 4 }, false)) return false;
    auto *gfd = static_cast<WIN32_FIND_DATAW_s32 *>(tt_heap_alloc(sizeof fd, true));
    if (!gfd) return false;
    refs.hold(gfd, tt_heap_free);
    HRESULT fhr;
    { tt::AppCall app; fhr = d->GetFindData(gfd); }
    if (fhr >= 0) fd = *gfd;
    else memset(&fd, 0, sizeof fd);   /* that the object is there is enough */
    return true;
}

/* an absolute Windows path -> its list; the file must exist unless the bind context describes it */
static HRESULT parse_path(const wstr &path, void *pbc, Pidl &out)
{
    WIN32_FIND_DATAW_s32 fd;
    if (bind_find_data(pbc, fd)) out = pidl_for_path(path, (fd.dwFileAttributes & A_DIR) != 0);
    else {
        bool found;
        out = path_list(path, -1, &found);
        if (!found) return last_hr();
    }
    return out.empty() ? E_INVALIDARG : S_OK;
}

/* a name the desktop parses: backslashes only, no empty, "." or ".." component, no "c:name" */
static bool plain_path(const wstr &p)
{
    if (p.find(u'/') != wstr::npos || (is_drive(p) && p.size() > 2 && p[2] != u'\\')) return false;
    for (size_t s = is_unc(p) ? 2 : 0; s < p.size();) {
        size_t e = p.find(u'\\', s);
        wstr c = p.substr(s, e == wstr::npos ? e : e - s);
        if (c.empty() || c == W(u".") || c == W(u"..")) return false;
        s = e == wstr::npos ? p.size() : e + 1;
    }
    return true;
}

/* the part of an absolute list below the folder `dir` ("" = below My Computer) */
static Pidl below(const Pidl &abs, const wstr &dir)
{
    size_t off = 0, n = abs.size();
    Loc l;
    while (off + 2 < n) {
        uint16_t cb;
        memcpy(&cb, &abs[off], 2);
        if (cb < 2 || cb > n - off) break;
        step(l, decode(&abs[off]));
        off += cb;
        if (dir.empty() ? l.kind == Ns::Computer : l.kind == Ns::Fs && !icmp(l.path, dir))
            return Pidl(abs.begin() + (ptrdiff_t)off, abs.end());
    }
    return Pidl();
}

static bool class_registered(const GUID &g)
{
    auto open = TT_BUILTIN_FN("advapi32", RegOpenKeyExW, LONG, HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    auto close = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HANDLE);
    HANDLE k = nullptr;
    wstr name = wstr(W(u"CLSID\\")) + guid_text(g).substr(2);
    if (!open || open((HANDLE)(intptr_t)(int32_t)0x80000000 /* HKEY_CLASSES_ROOT */, name.c_str(), 0, 0x20019 /* KEY_READ */, &k)) return false;
    if (close) close(k);
    return true;
}

static bool in_desktop_namespace(const GUID &g)
{
    auto open = TT_BUILTIN_FN("advapi32", RegOpenKeyExW, LONG, HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    auto close = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HANDLE);
    if (!open) return false;
    wstr sub = wstr(W(u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Desktop\\NameSpace\\")) + guid_text(g).substr(2);
    static const HANDLE roots[2] = {
        (HANDLE)(intptr_t)(int32_t)0x80000002 /* HKEY_LOCAL_MACHINE */,
        (HANDLE)(intptr_t)(int32_t)0x80000001 /* HKEY_CURRENT_USER */,
    };
    for (HANDLE root : roots) {
        HANDLE k = nullptr;
        if (!open(root, sub.c_str(), 0, 0x20019 /* KEY_READ */, &k)) {
            if (close) close(k);
            return true;
        }
    }
    return false;
}

/* a name below `base` -> the items that lead there from it: "::{GUID}\::{GUID}\rest", in My Computer also "C:\rest" */
static HRESULT parse_below(const Loc &base, const wstr &name, void *pbc, Pidl &out)
{
    auto from = TT_BUILTIN_FN("ole32", CLSIDFromString, HRESULT, const WCHAR *, GUID *);
    out = pidl_desktop();   /* no items yet */
    Loc l = base;
    for (size_t pos = 0; pos < name.size();) {
        size_t e = name.find(u'\\', pos);
        wstr part = name.substr(pos, e == wstr::npos ? e : e - pos);
        if (!starts(part, u"::")) {
            /* a file system path from the folder reached */
            wstr rest = drive_root(name.substr(pos)), dir;
            bool drive = l.kind == Ns::Computer;
            if (!plain_path(rest) || (drive && !is_drive(rest))) return E_INVALIDARG;
            if (!drive && !l.fs_path(dir)) {
                if (l.kind == Ns::Virtual && l.guid == CLSID_ControlPanel_) {
                    wstr sys = csidl_path(0x25 /* CSIDL_SYSTEM */);
                    wstr target = is_drive(rest) ? full_path(rest) : join(sys, rest);
                    wstr leaf = base_name(target);
                    if (!sys.empty() && windows_name(leaf) && leaf.size() > 4 &&
                        !icmp(leaf.substr(leaf.size() - 4), W(u".cpl")) &&
                        !icmp(target, join(sys, leaf))) {
                        DWORD fa = file_attrs(target);
                        if (fa != NO_ATTRS && !(fa & A_DIR)) {
                            Pidl p = file_item(leaf, false, 0, 0);
                            out = pidl_concat(out, p.data());
                            return S_OK;
                        }
                    }
                    return HR_FILE_NOT_FOUND;
                }
                return (l.kind == Ns::Virtual && l.guid == CLSID_Network_)
                    ? (HRESULT)0x80070043 /* HRESULT_FROM_WIN32(ERROR_BAD_NET_NAME) */
                    : HR_FILE_NOT_FOUND;
            }
            Pidl p;
            HRESULT hr = parse_path(full_path(drive ? rest : join(dir, rest)), pbc, p);
            if (hr >= 0 && (p = below(p, dir)).size() <= 2) hr = E_INVALIDARG;
            if (hr >= 0) out = pidl_concat(out, p.data());
            return hr;
        }
        GUID g;
        /* CLSID_NULL names no class at all: E_INVALIDARG, unlike an unregistered one (Windows) */
        if (!from || from(part.c_str() + 2, &g) < 0 || g == GUID{}) return E_INVALIDARG;
        const Virtual *v = find_virtual(g);
        if (!v) {
            bool in_ns = (l.kind == Ns::Desktop) && in_desktop_namespace(g);
            if (!in_ns && !class_registered(g)) return HR_FILE_NOT_FOUND;
            if (l.kind == Ns::Desktop && !in_ns) return E_INVALIDARG;
        }
        out.resize(out.size() - 2);
        if (l.kind == Ns::Desktop && v) put_virtual(out, *v);
        else put_reg(out, g, l.kind == Ns::Desktop ? 0x1F : l.kind == Ns::Computer ? 0x2E : 0x71);
        put_end(out);
        l = walk(base, out.data());
        pos = e == wstr::npos ? name.size() : e + 1;
    }
    return S_OK;
}

static HRESULT parse_shell_url(const wstr &rest, void *pbc, Pidl &out)
{
    size_t e = rest.find(u'\\');
    wstr folder = rest.substr(0, e);
    if (starts(folder, u"::")) return parse_below(Loc(), rest, pbc, out);
    static const struct { const char16_t *name; int csidl; } names[] = {
        { u"Desktop", 0 }, { u"ThisPCDesktopFolder", 0x10 }, { u"Personal", 5 }, { u"MyComputerFolder", 0x11 }, { u"RecycleBinFolder", 0xA },
        { u"ControlPanelFolder", 3 }, { u"NetworkPlacesFolder", 0x12 }, { u"PrintersFolder", 4 }, { u"ConnectionsFolder", 0x31 },
        { u"InternetFolder", 1 }, { u"AppData", 0x1A }, { u"Local AppData", 0x1C }, { u"Common AppData", 0x23 }, { u"Profile", 0x28 },
        { u"Programs", 2 }, { u"Common Programs", 0x17 }, { u"Start Menu", 0xB }, { u"Common Start Menu", 0x16 }, { u"Startup", 7 },
        { u"Common Startup", 0x18 }, { u"Common Desktop", 0x19 }, { u"Common Documents", 0x2E }, { u"Favorites", 6 }, { u"Fonts", 0x14 },
        { u"My Music", 0xD }, { u"My Pictures", 0x27 }, { u"My Video", 0xE }, { u"NetHood", 0x13 }, { u"PrintHood", 0x1B },
        { u"Recent", 8 }, { u"SendTo", 9 }, { u"Templates", 0x15 }, { u"System", 0x25 }, { u"SystemX86", 0x29 }, { u"Windows", 0x24 },
        { u"ProgramFiles", 0x26 }, { u"ProgramFilesX86", 0x2A }, { u"ProgramFilesCommon", 0x2B }, { u"ProgramFilesCommonX86", 0x2C },
        { u"Cache", 0x20 }, { u"Cookies", 0x21 }, { u"History", 0x22 }, { u"CommonMusic", 0x35 }, { u"CommonPictures", 0x36 },
        { u"CommonVideo", 0x37 }, { u"Administrative Tools", 0x30 }, { u"Common Administrative Tools", 0x2F },
    };
    wstr path;
    bool found = false;
    if (!icmp(folder, W(u"Downloads"))) {
        auto fn = TT_BUILTIN_FN("shell32", SHGetKnownFolderPath, HRESULT, const GUID *, DWORD, HANDLE, WCHAR **);
        WCHAR *p = nullptr;
        if (fn && fn(&KF_Downloads_, 0, nullptr, &p) >= 0 && p) { path = p; found = true; tt_CoTaskMemFree(p); }
    }
    for (const auto &n : names) {
        if (found || icmp(folder, W(n.name))) continue;
        found = true;
        path = csidl_path(n.csidl);
        if (e == wstr::npos && pidl_for_csidl(n.csidl, out)) return S_OK;
    }
    if (!found) return HR_FILE_NOT_FOUND;
    if (path.empty()) return E_INVALIDARG;
    if (e != wstr::npos && !plain_path(rest.substr(e + 1))) return E_INVALIDARG;
    return parse_path(e == wstr::npos ? path : join(path, rest.substr(e + 1)), pbc, out);
}

HRESULT parse_absolute(const wstr &name, void *pbc, Pidl &out)
{
    if (name.empty()) { out = pidl_for_virtual(CLSID_MyComputer_); return S_OK; }
    if (starts(name, u"::{")) return parse_below(Loc(), name, pbc, out);
    if (starts(name, u"shell:")) return parse_shell_url(name.substr(6), pbc, out);
    if (starts(name, u"file:")) {
        auto fn = TT_BUILTIN_FN("shlwapi", PathCreateFromUrlW, HRESULT, const WCHAR *, WCHAR *, DWORD *, DWORD);
        if (!fn) return E_INVALIDARG;
        size_t cap = 0;
        if (!tt::checked_add(name.size(), (size_t)16u, &cap) || cap > UINT32_MAX) return E_OUTOFMEMORY;
        std::vector<WCHAR> b;
        for (int tries = 0; tries < 4; tries++) {
            if (!tt::try_vec_grow(b, cap)) return E_OUTOFMEMORY;
            b.resize(cap);
            DWORD n = (DWORD)b.size();
            HRESULT hr = fn(name.c_str(), b.data(), &n, 0);
            if (hr == S_OK) return parse_path(b.data(), pbc, out);
            if (hr != E_POINTER || n < cap || n >= UINT32_MAX) return E_INVALIDARG;
            cap = (size_t)n + 1u;
        }
        return E_INVALIDARG;
    }
    wstr p = drive_root(name);
    if (is_url(p)) {
        out.clear();
        if (!put_url(out, p)) return E_INVALIDARG;
        put_end(out);
        return S_OK;
    }
    if (!plain_path(p)) return E_INVALIDARG;
    if (is_drive(p) || is_unc(p)) return parse_path(full_path(p), pbc, out);
    return parse_path(full_path(join(desktop_dir(), p)), pbc, out);
}

/* ------------------------------------------------------------------ IEnumIDList */

namespace {

class EnumIDListImpl final : public tt::Com<EnumIDListImpl, IEnumIDList_s32> {
    std::vector<Pidl> items_;
    size_t idx_ = 0;
public:
    explicit EnumIDListImpl(std::vector<Pidl> items) : items_(std::move(items)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IEnumIDList_s32 });
    }
    HRESULT WINAPI Next(ULONG celt, void **rgelt, ULONG *fetched) override
    {
        ULONG zero = 0;
        if (fetched) {
            if (!can_write(fetched, sizeof(ULONG)) || !tt_poke_copy(fetched, &zero, sizeof zero))
                return E_POINTER;
        }
        if (celt > 1 && !fetched) return E_INVALIDARG;
        size_t bytes = 0;
        if (celt && (!rgelt || !tt::checked_mul((size_t)celt, sizeof(void *), &bytes) || !can_write(rgelt, bytes)))
            return E_POINTER;
        if (!celt) return S_OK;
        size_t avail = idx_ < items_.size() ? items_.size() - idx_ : 0;
        if (!avail) {
            void *null_p = nullptr;
            if (!tt_poke_copy(rgelt, &null_p, sizeof null_p)) return E_POINTER;
            return S_FALSE;
        }
        ULONG want = (ULONG)(celt < avail ? celt : avail);
        std::vector<void *> staged;
        if (!tt::try_vec_grow(staged, want)) return E_OUTOFMEMORY;
        size_t start = idx_;
        auto rollback = [&]() {
            for (void *p : staged) tt_CoTaskMemFree(p);
            idx_ = start;
        };
        for (ULONG i = 0; i < want; i++) {
            void *dup = pidl_dup(items_[start + i]);
            if (!dup) {
                rollback();
                return E_OUTOFMEMORY;
            }
            staged.push_back(dup);
        }
        if (fetched && !tt_poke_copy(fetched, &want, sizeof want)) {
            rollback();
            return E_POINTER;
        }
        if (!tt_poke_copy(rgelt, staged.data(), (size_t)want * sizeof(void *))) {
            if (fetched) tt_poke_copy(fetched, &zero, sizeof zero);
            rollback();
            return E_POINTER;
        }
        idx_ = start + want;
        return S_OK;   /* a part of them is success too */
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = items_.size() - idx_;
        idx_ += celt <= rem ? celt : rem;
        return celt <= rem ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumIDList_s32 **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        std::vector<Pidl> copy;
        if (!items_.empty()) {
            if (!tt::try_vec_grow(copy, items_.size())) return E_OUTOFMEMORY;
            for (const Pidl &it : items_) {
                Pidl p;
                if (!it.empty()) {
                    if (!tt::try_vec_grow(p, it.size())) return E_OUTOFMEMORY;
                    p.assign(it.begin(), it.end());
                }
                copy.push_back(std::move(p));
            }
        }
        auto *c = new (std::nothrow) EnumIDListImpl(std::move(copy));
        if (!c) return E_OUTOFMEMORY;
        c->idx_ = idx_;
        IEnumIDList_s32 *iface = c;
        if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { c->Release(); return E_POINTER; }
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IShellFolder2 + IPersistFolder2 */

class ShellFolderImpl;

class ShellFolderPersist final : public tt::Com<ShellFolderPersist, IPersistFolder3_s32> {
    ShellFolderImpl *owner_;
public:
    explicit ShellFolderPersist(ShellFolderImpl *owner);
    ~ShellFolderPersist();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetClassID(GUID *clsid) override;
    HRESULT WINAPI Initialize(const void *pidl) override;
    HRESULT WINAPI GetCurFolder(void **out) override;
    HRESULT WINAPI InitializeEx(void *pbc, const void *pidlRoot, const void *ppfti) override;
    HRESULT WINAPI GetFolderTargetInfo(void *ppfti) override;
};

class ShellFolderIcon final : public tt::Com<ShellFolderIcon, IShellIcon> {
    ShellFolderImpl *owner_;
public:
    explicit ShellFolderIcon(ShellFolderImpl *owner);
    ~ShellFolderIcon();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetIconOf(const void *pidl, UINT flags, int *pIconIndex) override;
};

class ShellFolderNameLimits final : public tt::Com<ShellFolderNameLimits, IItemNameLimits> {
    ShellFolderImpl *owner_;
public:
    explicit ShellFolderNameLimits(ShellFolderImpl *owner);
    ~ShellFolderNameLimits();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetValidCharacters(WCHAR **validchars, WCHAR **invalidchars) override;
    HRESULT WINAPI GetMaxLength(const WCHAR *name, int *max_length) override;
};

class EnumExtraSearchImpl final : public tt::Com<EnumExtraSearchImpl, IEnumExtraSearch> {
    std::vector<EXTRASEARCH_s32> items_;
    size_t idx_ = 0;
public:
    EnumExtraSearchImpl() = default;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumExtraSearch }); }
    HRESULT WINAPI Next(ULONG celt, EXTRASEARCH_s32 *rgelt, ULONG *pceltFetched) override
    {
        if (pceltFetched) {
            if (!can_write(pceltFetched, sizeof(*pceltFetched))) return E_POINTER;
            *pceltFetched = 0;
        }
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (celt > 0) {
            size_t bytes = 0;
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(EXTRASEARCH_s32), &bytes) || !can_write(rgelt, bytes))
                return E_POINTER;
        }
        ULONG got = 0;
        while (got < celt && idx_ < items_.size()) rgelt[got++] = items_[idx_++];
        if (pceltFetched) *pceltFetched = got;
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t avail = idx_ < items_.size() ? items_.size() - idx_ : 0;
        if (celt <= avail) { idx_ += celt; return S_OK; }
        idx_ = items_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumExtraSearch **ppenum) override
    {
        if (!ppenum || !can_write(ppenum, sizeof(*ppenum))) return E_POINTER;
        *ppenum = nullptr;
        auto *c = new (std::nothrow) EnumExtraSearchImpl();
        if (!c) return E_OUTOFMEMORY;
        c->items_ = items_;
        c->idx_ = idx_;
        *ppenum = c;
        return S_OK;
    }
};

/* the columns a folder has ([fmtid, pid], title, width, state) */
struct Column { GUID fmt; DWORD pid; const char16_t *title; int width; DWORD state; };
static const Column columns[] = {
    { { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } }, 10, u"Name", 30, 0x11 },
    { { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } }, 12, u"Size", 15, 0x12 },
    { { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } }, 4, u"Item type", 20, 0x11 },
    { { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } }, 14, u"Date modified", 20, 0x13 },
    { { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } }, 13, u"Attributes", 10, 0x11 },
};
struct SHELLDETAILS_s32 { int fmt, width; STRRET_s32 str; };

static bool dup_text(const wstr &s, STRRET_s32 *out)
{
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc((s.size() + 1) * 2);
    if (!p) return false;
    memcpy(p, s.c_str(), (s.size() + 1) * 2);
    out->uType = 0 /* STRRET_WSTR */;
    out->pOleStr = p;
    return true;
}

struct PERSIST_FOLDER_TARGET_INFO_s32 {
    void *pidlTargetFolder;
    WCHAR szTargetParsingName[260];
    WCHAR szNetworkProvider[260];
    DWORD dwAttributes;
    int csidl;
};
static_assert(sizeof(PERSIST_FOLDER_TARGET_INFO_s32) == (TT_64 ? 1056 : 1052));

class ShellFolderImpl final : public tt::Com<ShellFolderImpl, IShellFolder2_s32> {
    Place place_;
    bool docobj_ = false;
    mutable pthread_mutex_t target_mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool has_target_ = false;
    Pidl target_pidl_;
    wstr target_name_;
    wstr target_net_;
    DWORD target_attrs_ = 0;
    int target_csidl_ = -1;
public:
    explicit ShellFolderImpl(Pidl abs, bool docobj = false) : place_(std::move(abs)), docobj_(docobj) {}
    ~ShellFolderImpl() { pthread_mutex_destroy(&target_mu_); }
    const Pidl &abs() const { return place_.abs(); }
    const Loc &loc() const { return place_.loc(); }
    bool docobj() const { return docobj_; }
    void assign(Pidl abs)
    {
        place_.set(std::move(abs));
        tt::SysvScopedLock lk(target_mu_);
        has_target_ = false;
        target_pidl_.clear();
        target_name_.clear();
        target_net_.clear();
        target_attrs_ = 0;
        target_csidl_ = -1;
    }
    void set_target_info(Pidl tpidl, wstr tname, wstr tnet, DWORD attrs, int csidl)
    {
        tt::SysvScopedLock lk(target_mu_);
        has_target_ = true;
        target_pidl_ = std::move(tpidl);
        target_name_ = std::move(tname);
        target_net_ = std::move(tnet);
        target_attrs_ = attrs;
        target_csidl_ = csidl;
    }
    int get_target_info(Pidl &tpidl, wstr &tname, wstr &tnet, DWORD &attrs, int &csidl) const
    {
        tt::SysvScopedLock lk(target_mu_);
        if (!has_target_) return 0;
        if (!target_pidl_.empty()) {
            if (!tt::try_vec_grow(tpidl, target_pidl_.size())) return -1;
            tpidl.assign(target_pidl_.begin(), target_pidl_.end());
        } else {
            tpidl.clear();
        }
        if (!tt::try_str_reserve(tname, target_name_.size()) || !tt::try_str_reserve(tnet, target_net_.size()))
            return -1;
        tname = target_name_;
        tnet = target_net_;
        attrs = target_attrs_;
        csidl = target_csidl_;
        return 1;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IShellFolder_s32 || g == IID_IShellFolder2_s32) {
            AddRef();
            void *iface = static_cast<IShellFolder2_s32 *>(this);
            if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { Release(); return E_POINTER; }
            return S_OK;
        }
        /* Win11 26100 (S147-RP-19): Desktop root IShellFolder exposes IPersist/Folder/Folder2, not IPersistFolder3. */
        if (g == IID_IPersist_s32 || g == IID_IPersistFolder_s32 || g == IID_IPersistFolder2_s32 ||
            (g == IID_IPersistFolder3_s32 && loc().kind != Ns::Desktop)) {
            auto *p = new (std::nothrow) ShellFolderPersist(this);
            if (!p) return E_OUTOFMEMORY;
            void *iface = static_cast<IPersistFolder3_s32 *>(p);
            if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { p->Release(); return E_POINTER; }
            return S_OK;
        }
        if (g == IID_IShellIcon) {
            auto *p = new (std::nothrow) ShellFolderIcon(this);
            if (!p) return E_OUTOFMEMORY;
            void *iface = static_cast<IShellIcon *>(p);
            if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { p->Release(); return E_POINTER; }
            return S_OK;
        }
        if (g == IID_IItemNameLimits) {
            auto *p = new (std::nothrow) ShellFolderNameLimits(this);
            if (!p) return E_OUTOFMEMORY;
            void *iface = static_cast<IItemNameLimits *>(p);
            if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { p->Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI ParseDisplayName(HWND, void *pbc, WCHAR *text, ULONG *eaten, void **ppidl, ULONG *attrs) override
    {
        if (!tt_probe_out_ptr(ppidl)) return E_INVALIDARG;
        if (!text) return E_INVALIDARG;
        std::u16string tmp;
        bool oom = false;
        if (!tt_peek_guest_wstr(text, tmp, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        wstr name;
        if (!tt::try_str_reset_resize(name, tmp.size())) return E_OUTOFMEMORY;
        if (!tmp.empty()) memcpy(&name[0], tmp.data(), tmp.size() * sizeof(WCHAR));
        Pidl rel;
        HRESULT hr;
        if (loc().kind == Ns::Desktop) hr = parse_absolute(name, pbc, rel);
        else if (name.empty()) hr = E_INVALIDARG;
        else hr = parse_below(loc(), name, pbc, rel);
        if (hr >= 0 && rel.empty()) hr = E_INVALIDARG;
        if (hr < 0) return hr;
        (void)eaten;   /* Windows leaves it alone */
        if (attrs && can_write(attrs, sizeof(*attrs)) && *attrs) {
            Loc l = child(rel.data());
            if (loc().kind == Ns::Virtual && loc().guid == CLSID_ControlPanel_ && l.kind == Ns::Fs)
                *attrs = SFGAO_CANLINK;
            else
                *attrs = answer(l, *attrs) | (l.kind == Ns::Virtual ? attributes(l, 0) & SFGAO_CANLINK : 0);
        }
        void *dup = pidl_dup(rel);
        if (!dup) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(ppidl, &dup, sizeof(dup))) {
            tt_CoTaskMemFree(dup);
            return E_INVALIDARG;
        }
        return S_OK;
    }

    HRESULT WINAPI EnumObjects(HWND, DWORD flags, IEnumIDList_s32 **out) override
    {
        if (!out || !can_write(out, sizeof(*out))) return E_POINTER;
        std::vector<Pidl> dirs, files;
        bool want_dirs = flags & 0x20 /* SHCONTF_FOLDERS */, want_files = flags & 0x40 /* SHCONTF_NONFOLDERS */;
        auto add = [&](const wstr &, const WIN32_FIND_DATAW_s32 &fd) {
            bool d = fd.dwFileAttributes & A_DIR;
            if ((fd.dwFileAttributes & 2) && !(flags & 0x80 /* SHCONTF_INCLUDEHIDDEN */)) return true;
            if (d ? want_dirs : want_files) (d ? dirs : files).push_back(file_item(fd));
            return true;
        };
        wstr d;
        if (loc().kind == Ns::Desktop && want_dirs)
            for (const Virtual &v : virtuals) if (v.on_desktop) dirs.push_back(pidl_for_virtual(*v.clsid));
        if (loc().kind == Ns::Computer && want_dirs) {
            auto drives = TT_BUILTIN_FN("kernel32", GetLogicalDrives, DWORD);
            DWORD m = drives ? drives() : 0;
            for (int i = 0; i < 26; i++) {
                if (!(m >> i & 1)) continue;
                const WCHAR r[] = { (WCHAR)(u'A' + i), u':', u'\\' };
                dirs.push_back(below(pidl_for_path(wstr(r, 3), 1), wstr()));
            }
        }
        if (loc().kind == Ns::Virtual && loc().guid == CLSID_ControlPanel_ && want_files) {
            wstr sys = csidl_path(0x25 /* CSIDL_SYSTEM */);
            if (!sys.empty())
                each_file(sys, [&](const wstr &n, const WIN32_FIND_DATAW_s32 &fd) {
                    if (!(fd.dwFileAttributes & A_DIR) && n.size() > 4 &&
                        !icmp(n.substr(n.size() - 4), W(u".cpl")))
                        files.push_back(file_item(fd));
                    return true;
                });
        }
        if (loc().fs_path(d) && !each_file(d, add) && loc().kind == Ns::Fs) return last_hr();
        size_t total_dirs = 0;
        if (!tt::checked_add(dirs.size(), files.size(), &total_dirs) || !tt::try_vec_grow(dirs, total_dirs))
            return E_OUTOFMEMORY;
        dirs.insert(dirs.end(), std::make_move_iterator(files.begin()), std::make_move_iterator(files.end()));
        auto *en = new (std::nothrow) EnumIDListImpl(std::move(dirs));
        if (!en) return E_OUTOFMEMORY;
        IEnumIDList_s32 *iface = en;
        if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { en->Release(); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI BindToObject(const void *pidl, void *pbc, const GUID &riid, void **out) override
    {
        if (!out || !can_write(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        GUID iid;
        if (!tt_probe_guid_ref(riid, &iid)) return E_POINTER;
        Pidl snap = pidl_copy(pidl);
        size_t n = snap.size();
        if (n <= 2) return E_INVALIDARG;
        /* a namespace extension on the way: the rest is its business */
        Loc l = loc();
        const uint8_t *p = snap.data();
        for (size_t off = 0; off + 2 < n && l.kind != Ns::Invalid;) {
            uint16_t cb;
            memcpy(&cb, p + off, 2);
            if (cb < 2 || cb > n - off) { l.kind = Ns::Invalid; break; }
            step(l, decode(p + off));
            off += cb;
            if (l.kind != Ns::Virtual || find_virtual(l.guid)) continue;
            Pidl at(p, p + off);
            put_end(at);
            at = pidl_concat(abs(), at.data());
            if (off + 2 >= n) return bind_registered(l.guid, at, iid, out);
            IShellFolder_s32 *ext = nullptr;
            HRESULT hr = bind_registered(l.guid, at, IID_IShellFolder_s32, (void **)&ext);
            if (hr < 0 || !ext) return hr < 0 ? hr : E_FAIL;
            if (!tt_probe_com_slots(ext, { 2, 5 })) {
                tt::com_release_safe(ext);
                return E_FAIL;
            }
            tt::CallRefs refs;
            refs.hold(ext, [](void *x) { tt::com_release_safe(static_cast<IShellFolder_s32 *>(x)); });
            size_t tail = n - off;
            void *gpidl = tt_heap_alloc(tail, false);
            if (!gpidl) return E_OUTOFMEMORY;
            memcpy(gpidl, p + off, tail);
            refs.hold(gpidl, tt_heap_free);
            GUID *giid = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
            if (!giid) return E_OUTOFMEMORY;
            *giid = iid;
            refs.hold(giid, tt_heap_free);
            { tt::AppCall app; hr = ext->BindToObject(gpidl, pbc, *giid, out); }
            return hr;
        }
        if (l.kind == Ns::Invalid) return E_INVALIDARG;
        /* a folder that is gone can be bound to, a file cannot (except HTML doc-objects) */
        bool is_docobj = false;
        if (l.kind == Ns::Fs && !l.dir) {
            if ((l.path.size() > 5 && !icmp(l.path.substr(l.path.size() - 5), W(u".html"))) ||
                (l.path.size() > 4 && !icmp(l.path.substr(l.path.size() - 4), W(u".htm")))) {
                is_docobj = true;
            } else {
                return iid == IID_IUnknown ? E_NOTIMPL : E_FAIL;
            }
        }
        Pidl full = pidl_concat(abs(), snap.data());
        auto *f = new (std::nothrow) ShellFolderImpl(std::move(full), is_docobj);
        if (!f) return E_OUTOFMEMORY;
        HRESULT hr = f->QueryInterface(iid, out);
        f->Release();
        return hr;
    }
    HRESULT WINAPI BindToStorage(const void *pidl, void *pbc, const GUID &riid, void **out) override
    {
        return BindToObject(pidl, pbc, riid, out);
    }

    HRESULT WINAPI CompareIDs(LPARAM lparam, const void *a, const void *b) override
    {
        Pidl sa = pidl_copy(a), sb = pidl_copy(b);
        if (sa.empty() || sb.empty()) return E_INVALIDARG;
        if ((lparam & 0xFFFF) >= (LPARAM)(sizeof columns / sizeof *columns) && !(lparam & 0x10000000)) return E_INVALIDARG;
        size_t ox = 0, oy = 0;
        int r = 0;
        while (ox + 2 <= sa.size() && oy + 2 <= sb.size()) {
            uint16_t cx, cy;
            memcpy(&cx, &sa[ox], 2); memcpy(&cy, &sb[oy], 2);
            /* the Desktop (an empty list in the desktop folder) sorts after every other item */
            if (!cx || !cy) { r = (cx ? 1 : cy ? -1 : 0) * (ox == 0 && abs().size() == 2 ? -1 : 1); break; }
            if (cx < 2 || cx > sa.size() - ox || cy < 2 || cy > sb.size() - oy) break;
            if ((r = item_compare(&sa[ox], &sb[oy])) != 0) break;
            ox += cx; oy += cy;
        }
        return (HRESULT)(USHORT)(r < 0 ? -1 : r > 0);
    }

    HRESULT WINAPI CreateViewObject(HWND hwnd, const GUID &riid, void **out) override
    {
        if (!out || !can_write(out, sizeof(*out))) return E_INVALIDARG;
        *out = nullptr;
        GUID iid;
        if (!tt_probe_guid_ref(riid, &iid)) return E_POINTER;
        if (iid == IID_IShellView_) {
            struct { UINT size; IShellFolder_s32 *psf; void *outer, *cb; } c = { sizeof c, this, nullptr, nullptr };
            auto fn = TT_BUILTIN_FN("shell32", SHCreateShellFolderView, HRESULT, const void *, void **);
            return fn ? fn(&c, out) : E_FAIL;
        }
        if (is_menu(iid)) return context_menu(hwnd, 0, nullptr, iid, out);
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetAttributesOf(UINT n, const void **pidls, ULONG *inout) override
    {
        if (!inout || !can_write(inout, sizeof(*inout))) return E_INVALIDARG;
        if (n && !valid_array(n, pidls)) return E_INVALIDARG;
        DWORD want = *inout, all = ~0u;
        if (!n) all = loc().kind == Ns::Computer ? attributes(loc(), want) & want & ~SFGAO_CANLINK : attributes(loc(), want) & want;
        for (UINT i = 0; i < n; i++) {
            Pidl snap = pidl_copy(pidls[i]);
            Loc l = walk_buf(loc(), snap.data(), snap.size());
            if (l.kind == Ns::Invalid || (loc().kind == Ns::Computer && snap.size() <= 2)) return E_INVALIDARG;
            if ((want & SFGAO_VALIDATE) && l.kind == Ns::Fs && file_attrs(l.path) == NO_ATTRS) return HR_FILE_NOT_FOUND;
            if (loc().kind == Ns::Virtual && loc().guid == CLSID_ControlPanel_ && l.kind == Ns::Fs) {
                all &= (!l.file && (want & SFGAO_VALIDATE)) ? SFGAO_VALIDATE : want & SFGAO_CANLINK;
                continue;
            }
            /* Multi-level PIDL: IShellFolder::GetAttributesOf inspects the first child item on Windows */
            bool simple = last_item_buf(snap.data(), snap.size()) == snap.data();
            Loc attr_loc = l;
            if (!simple && snap.size() > 2) {
                attr_loc = loc();
                step(attr_loc, decode(snap.data()));
            }
            all &= n > 1 ? attributes(attr_loc, want) : simple ? answer(l, want) : attributes(attr_loc, want) & want;
        }
        if (n > 1) {
            /* several items: what can be done with all of them */
            const DWORD change = SFGAO_CANMOVE | SFGAO_CANRENAME | SFGAO_CANDELETE;
            all &= SFGAO_CANCOPY | SFGAO_CANLINK | SFGAO_HASPROPSHEET | SFGAO_DROPTARGET | SFGAO_FILESYSTEM | (want & change ? change : 0);
        }
        *inout = all;
        return S_OK;
    }

    HRESULT WINAPI GetUIObjectOf(HWND hwnd, UINT n, const void **pidls, const GUID &riid, UINT *, void **out) override
    {
        if (!out || !can_write(out, sizeof(*out))) return E_INVALIDARG;
        *out = nullptr;
        GUID iid;
        if (!tt_probe_guid_ref(riid, &iid)) return E_POINTER;
        if (n ? !valid_array(n, pidls) : !is_menu(iid)) return E_INVALIDARG;
        if (is_menu(iid)) return context_menu(hwnd, n, pidls, iid, out);
        if (iid == IID_IDataObject_s32) {
            auto fn = TT_BUILTIN_FN("shell32", SHCreateDataObject, HRESULT, const void *, UINT, const void **, tt::IUnknown *, const GUID *, void **);
            return fn ? fn(abs().data(), n, pidls, nullptr, &iid, out) : E_FAIL;
        }
        if ((iid == IID_IExtractIconW_sf || iid == IID_IExtractIconA_sf) && n == 1) {
            Loc l = child(pidls[0]);
            wstr path;
            if (!l.fs_path(path)) path = W(u"shell32.dll");
            auto fn = TT_BUILTIN_FN("shell32", SHCreateFileExtractIconW, HRESULT, const WCHAR *, DWORD, const GUID *, void **);
            return fn ? fn(path.c_str(), (l.kind == Ns::Fs && !l.file) ? 0x10u : 0x80u, &iid, out) : E_FAIL;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetDisplayNameOf(const void *pidl, DWORD flags, STRRET_s32 *out) override
    {
        if (!out || !can_write(out, sizeof(*out))) return E_INVALIDARG;
        Pidl snap = pidl_copy(pidl);
        if (snap.empty()) return E_INVALIDARG;
        Loc l = walk_buf(loc(), snap.data(), snap.size());
        if (l.kind == Ns::Invalid) return E_INVALIDARG;
        /* more than one item: for filesystem items, the name that leads there from here is the whole path */
        if (l.kind == Ns::Fs && snap.size() > 2 && last_item_buf(snap.data(), snap.size()) != snap.data() && (flags & SHGDN_FORPARSING)) flags &= ~SHGDN_INFOLDER;
        wstr s = last_name(l, snap.size() > 2 ? snap.data() : abs().data(), flags);
        return dup_text(s, out) ? S_OK : E_OUTOFMEMORY;
    }

    HRESULT WINAPI SetNameOf(HWND, const void *pidl, const WCHAR *name, DWORD, void **out) override
    {
        if (out) tt_probe_out_ptr(out);
        size_t len = 0;
        Pidl snap = pidl_copy(pidl);
        if (snap.size() <= 2 || !name || !tt_safe_wcsnlen(name, 256, &len) || !len || len > 255) return E_INVALIDARG;
        wstr nn;
        if (!tt::try_str_reset_resize(nn, len)) return E_OUTOFMEMORY;
        if (!tt_probe_peek_copy(&nn[0], name, len * sizeof(WCHAR))) return E_INVALIDARG;
        Loc l = walk_buf(loc(), snap.data(), snap.size());
        /* only a file or folder by its own name: the Documents item's path is the folder of the user's data */
        if (l.kind != Ns::Fs || !l.file) return E_FAIL;
        bool control = false;
        for (WCHAR c : nn) control |= c < 0x20;
        while (!nn.empty() && (nn.back() == u'.' || nn.back() == u' ')) nn.pop_back();
        if (control || nn.empty() || nn.find_first_of(W(u"\\/:*?\"<>|")) != wstr::npos) return HR_CANCELLED;
        wstr to = l.path.substr(0, l.path.find_last_of(u'\\') + 1) + nn;
        if (to != l.path) {
            auto mv = TT_BUILTIN_FN("kernel32", MoveFileW, BOOL, const WCHAR *, const WCHAR *);
            if (!mv || !mv(l.path.c_str(), to.c_str())) return (HRESULT)(0x80070000u | (last_error() & 0xFFFF));
            DWORD fa = file_attrs(to);
            auto note = TT_BUILTIN_FN("shell32", SHChangeNotify, void, LONG, UINT, const void *, const void *);
            if (note) note(fa != NO_ATTRS && (fa & A_DIR) ? 0x20000 /* SHCNE_RENAMEFOLDER */ : 1 /* RENAMEITEM */,
                           5 /* SHCNF_PATHW */, l.path.c_str(), to.c_str());
        }
        if (out && can_write(out, sizeof(*out))) {
            /* same parent, new last item */
            const uint8_t *sb = snap.data();
            const uint8_t *last = last_item_buf(sb, snap.size());
            Pidl r(sb, last ? last : sb), leaf = pidl_for_path(to), f = last_of(leaf);
            if (f.empty()) return S_OK;
            r.insert(r.end(), f.begin(), f.end());
            void *dup = pidl_dup(r);
            if (!dup) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(out, &dup, sizeof(dup))) {
                tt_CoTaskMemFree(dup);
                return E_POINTER;
            }
        }
        return S_OK;
    }

    /* IShellFolder2 */
    HRESULT WINAPI GetDefaultSearchGUID(GUID *) override { return E_NOTIMPL; }
    HRESULT WINAPI EnumSearches(void **out) override
    {
        if (!out || !can_write(out, sizeof(*out))) return E_POINTER;
        auto *en = new (std::nothrow) EnumExtraSearchImpl();
        if (!en) return E_OUTOFMEMORY;
        void *iface = en;
        if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { en->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetDefaultColumn(DWORD, ULONG *, ULONG *) override
    {
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetDefaultColumnState(UINT i, DWORD *state) override
    {
        if (!state || !can_write(state, sizeof(*state)) || i >= sizeof columns / sizeof *columns) return E_INVALIDARG;
        *state = columns[i].state;
        return S_OK;
    }
    HRESULT WINAPI GetDetailsEx(const void *pidl, const PROPERTYKEY *key, void *pv) override;
    HRESULT WINAPI GetDetailsOf(const void *pidl, UINT i, void *out) override
    {
        auto *d = (SHELLDETAILS_s32 *)out;
        if (!d || !can_write(d, sizeof(*d))) return E_INVALIDARG;
        if (i >= sizeof columns / sizeof *columns) return E_INVALIDARG;
        d->fmt = i == 1 ? 1 /* LVCFMT_RIGHT */ : 0;
        d->width = columns[i].width;
        wstr s = W(columns[i].title);
        if (pidl) {
            Pidl snap = pidl_copy(pidl);
            Loc l = snap.size() > 2 ? walk_buf(loc(), snap.data(), snap.size()) : Loc{ .kind = Ns::Invalid };
            if (l.kind == Ns::Invalid) return E_INVALIDARG;
            s = detail(l, snap.data(), i);
        }
        return dup_text(s, &d->str) ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI MapColumnToSCID(UINT i, PROPERTYKEY *key) override
    {
        if (!key || !can_write(key, sizeof(*key)) || i >= sizeof columns / sizeof *columns) return E_INVALIDARG;
        memcpy(key, &columns[i].fmt, 16);
        memcpy((char *)key + 16, &columns[i].pid, 4);
        return S_OK;
    }

private:
    Loc child(const void *pidl) const { return walk(loc(), pidl); }

    bool valid_array(UINT n, const void **pidls) const
    {
        size_t bytes = 0;
        if (!pidls || !tt::checked_mul((size_t)n, sizeof(void *), &bytes) || !can_read(pidls, bytes)) return false;
        for (UINT i = 0; i < n; i++) if (!pidl_size(pidls[i])) return false;
        return true;
    }
    static bool is_menu(const GUID &riid) { return riid == IID_IContextMenu_ || riid == IID_IContextMenu2_ || riid == IID_IContextMenu3_; }
    static Pidl last_of(const Pidl &p)
    {
        const uint8_t *l = last_item_buf(p.data(), p.size());
        return l ? Pidl(l, p.data() + p.size()) : Pidl();
    }
    HRESULT context_menu(HWND hwnd, UINT n, const void **pidls, const GUID &riid, void **out)
    {
        struct { HWND hwnd; void *cb; const void *folder; IShellFolder_s32 *psf; UINT n; const void **pidls; void *assoc; UINT keys; const void *hkeys; }
            dcm = { hwnd, nullptr, abs().data(), this, n, pidls, nullptr, 0, nullptr };
        auto fn = TT_BUILTIN_FN("shell32", SHCreateDefaultContextMenu, HRESULT, const void *, const GUID *, void **);
        return fn ? fn(&dcm, &riid, out) : E_FAIL;
    }
    /* a namespace extension: the registered class, initialized with its place */
    static HRESULT bind_registered(const GUID &clsid, const Pidl &full, const GUID &riid, void **out)
    {
        auto create = TT_BUILTIN_FN("ole32", CoCreateInstance, HRESULT, const GUID *, void *, DWORD, const GUID *, void **);
        IPersistFolder_s32 *pf = nullptr;
        HRESULT hr = create ? create(&clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_IPersistFolder_s32, (void **)&pf) : E_FAIL;
        if (hr < 0 || !pf) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_slots(pf, { 0, 2, 4 })) {
            tt::com_release_safe(pf);
            return E_FAIL;
        }
        tt::CallRefs refs;
        refs.hold(pf, [](void *x) { tt::com_release_safe(static_cast<IPersistFolder_s32 *>(x)); });
        size_t flen = full.size();
        void *gpidl = tt_heap_alloc(flen ? flen : 2, true);
        if (!gpidl) return E_OUTOFMEMORY;
        if (flen) memcpy(gpidl, full.data(), flen);
        refs.hold(gpidl, tt_heap_free);
        GUID *giid = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
        if (!giid) return E_OUTOFMEMORY;
        *giid = riid;
        refs.hold(giid, tt_heap_free);
        { tt::AppCall app; hr = pf->Initialize(gpidl); }
        if (hr >= 0) { tt::AppCall app; hr = pf->QueryInterface(*giid, out); }
        return hr;
    }
    wstr detail(const Loc &l, const void *pidl, UINT i) const
    {
        if (i == 0) return last_name(l, pidl, SHGDN_INFOLDER);
        struct { DWORD attrs; FILETIME_s32 c, a, w; DWORD hi, lo; } fa = {};
        auto fn = TT_BUILTIN_FN("kernel32", GetFileAttributesExW, BOOL, const WCHAR *, int, void *);
        if (l.kind != Ns::Fs || !fn || !fn(l.path.c_str(), 0, &fa)) return wstr();
        WCHAR b[128] = {};
        if (i == 1) {
            auto fmt = TT_BUILTIN_FN("shlwapi", StrFormatKBSizeW, WCHAR *, LONGLONG, WCHAR *, UINT);
            if (!(fa.attrs & A_DIR) && fmt) fmt((LONGLONG)((uint64_t)fa.hi << 32 | fa.lo), b, 128);
        } else if (i == 2) {
            struct { HANDLE icon; int idx; DWORD attrs; WCHAR name[260], type[80]; } fi = {};
            auto info = TT_BUILTIN_FN("shell32", SHGetFileInfoW, UINT_PTR, const WCHAR *, DWORD, void *, UINT, UINT);
            if (info) info(l.path.c_str(), fa.attrs, &fi, sizeof fi, 0x410 /* SHGFI_TYPENAME | SHGFI_USEFILEATTRIBUTES */);
            fi.type[79] = 0;
            return fi.type;
        } else if (i == 3) {
            auto fmt = TT_BUILTIN_FN("shlwapi", SHFormatDateTimeW, int, const void *, DWORD *, WCHAR *, UINT);
            if (fmt) fmt(&fa.w, nullptr, b, 128);
        } else {
            const struct { DWORD bit; char16_t c; } bits[] = { { 1, u'R' }, { 2, u'H' }, { 4, u'S' }, { 0x20, u'A' }, { 0x800, u'C' }, { 0x4000, u'E' } };
            size_t n = 0;
            for (auto &x : bits) if (fa.attrs & x.bit) b[n++] = (WCHAR)x.c;
        }
        return b;
    }
};

HRESULT WINAPI ShellFolderImpl::GetDetailsEx(const void *pidl, const PROPERTYKEY *key, void *pv)
{
    Pidl snap = pidl_copy(pidl);
    if (snap.empty() || !key || !pv || !can_read(key, 20) || !can_write(pv, sizeof(void *) == 8 ? 24 : 16 /* VARIANT */)) return E_INVALIDARG;
    Pidl full = pidl_concat(abs(), snap.data());
    auto make = TT_BUILTIN_FN("shell32", SHCreateItemFromIDList, HRESULT, const void *, const GUID *, void **);
    auto conv = TT_BUILTIN_FN("propsys", PropVariantToVariant, HRESULT, const PROPVARIANT *, void *);
    auto clear = TT_BUILTIN_FN("ole32", PropVariantClear, HRESULT, PROPVARIANT *);
    IShellItem2_s32 *item = nullptr;
    HRESULT hr = make && conv && clear ? make(full.data(), &IID_IShellItem2_s32, (void **)&item) : E_FAIL;
    if (hr < 0 || !item) return hr < 0 ? hr : E_FAIL;
    PROPVARIANT v = {};
    {
        tt::UnwindUndo undo_item(item, [](void *x) { tt::com_release_safe(static_cast<IShellItem2_s32 *>(x)); });
        { tt::AppCall app; hr = item->GetProperty(key, &v); }
        undo_item.end();
    }
    if (hr >= 0) hr = conv(&v, pv);
    clear(&v);
    tt::com_release_safe(item);
    return hr;
}

ShellFolderPersist::ShellFolderPersist(ShellFolderImpl *owner) : owner_(owner) { owner_->AddRef(); }
ShellFolderPersist::~ShellFolderPersist() { owner_->Release(); }
HRESULT WINAPI ShellFolderPersist::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
HRESULT WINAPI ShellFolderPersist::GetClassID(GUID *clsid)
{
    if (!clsid || !can_write(clsid, sizeof(*clsid))) return E_POINTER;
    if (owner_->docobj()) { *clsid = CLSID_ShellDocObjView_; return S_OK; }
    const Loc &l = owner_->loc();
    *clsid = l.kind == Ns::Desktop ? CLSID_ShellDesktop_s32 : l.kind == Ns::Computer ? CLSID_MyComputer_
             : l.kind == Ns::Virtual ? l.guid : CLSID_ShellFSFolder_s32;
    return S_OK;
}
HRESULT WINAPI ShellFolderPersist::Initialize(const void *pidl)
{
    if (!pidl && owner_->loc().kind == Ns::Desktop) return S_OK;   /* its place is fixed */
    Pidl p = pidl_copy(pidl);
    if (p.empty()) return E_INVALIDARG;
    if (walk(Loc(), p.data()).kind == Ns::Invalid) return E_INVALIDARG;
    owner_->assign(std::move(p));
    return S_OK;
}
HRESULT WINAPI ShellFolderPersist::GetCurFolder(void **out)
{
    if (!out || !can_write(out, sizeof(*out)) || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    void *p = pidl_dup(owner_->abs());
    if (!p) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &p, sizeof p)) { tt_CoTaskMemFree(p); return E_POINTER; }
    return S_OK;
}
HRESULT WINAPI ShellFolderPersist::InitializeEx(void *, const void *pidlRoot, const void *ppfti)
{
    bool has_ti = false;
    Pidl tpidl;
    wstr tname, tnet;
    DWORD tattrs = 0;
    int tcsidl = -1;
    if (ppfti) {
        std::unique_ptr<PERSIST_FOLDER_TARGET_INFO_s32> ti(new (std::nothrow) PERSIST_FOLDER_TARGET_INFO_s32{});
        if (!ti) return E_OUTOFMEMORY;
        if (!tt_peek_copy(ti.get(), ppfti, sizeof(*ti))) return E_INVALIDARG;
        if (ti->pidlTargetFolder) {
            tpidl = pidl_copy(ti->pidlTargetFolder);
            if (tpidl.empty()) return E_INVALIDARG;
        }
        size_t n1 = 0, n2 = 0;
        while (n1 < 260 && ti->szTargetParsingName[n1]) n1++;
        while (n2 < 260 && ti->szNetworkProvider[n2]) n2++;
        tname.assign(ti->szTargetParsingName, n1);
        tnet.assign(ti->szNetworkProvider, n2);
        tattrs = ti->dwAttributes;
        tcsidl = ti->csidl;
        has_ti = true;
    }
    HRESULT hr = Initialize(pidlRoot);
    if (hr < 0) return hr;
    if (has_ti) owner_->set_target_info(std::move(tpidl), std::move(tname), std::move(tnet), tattrs, tcsidl);
    return S_OK;
}
HRESULT WINAPI ShellFolderPersist::GetFolderTargetInfo(void *ppfti)
{
    if (!ppfti || !can_write(ppfti, sizeof(PERSIST_FOLDER_TARGET_INFO_s32))) return E_POINTER;
    std::unique_ptr<PERSIST_FOLDER_TARGET_INFO_s32> out(new (std::nothrow) PERSIST_FOLDER_TARGET_INFO_s32{});
    if (!out) return E_OUTOFMEMORY;
    Pidl tpidl;
    wstr tname, tnet;
    DWORD tattrs = 0;
    int tcsidl = -1;
    int ti_res = owner_->get_target_info(tpidl, tname, tnet, tattrs, tcsidl);
    if (ti_res < 0) return E_OUTOFMEMORY;
    if (ti_res == 0) {
        const Pidl &abs_p = owner_->abs();
        if (!abs_p.empty()) {
            if (!tt::try_vec_grow(tpidl, abs_p.size())) return E_OUTOFMEMORY;
            tpidl.assign(abs_p.begin(), abs_p.end());
        }
        const Loc &l = owner_->loc();
        if (l.kind == Ns::Fs) {
            if (!tt::try_str_reserve(tname, l.path.size())) return E_OUTOFMEMORY;
            tname = l.path;
            tattrs = l.file ? 0x80u : A_DIR;
        } else {
            if (!tt::try_str_reserve(tname, l.parse.size())) return E_OUTOFMEMORY;
            tname = l.parse;
            tattrs = A_DIR;
        }
        tcsidl = -1;
    }
    if (!tpidl.empty()) {
        out->pidlTargetFolder = pidl_dup(tpidl);
        if (!out->pidlTargetFolder) return E_OUTOFMEMORY;
    }
    size_t n1 = tname.size() < 259 ? tname.size() : 259;
    if (n1) memcpy(out->szTargetParsingName, tname.data(), n1 * sizeof(WCHAR));
    size_t n2 = tnet.size() < 259 ? tnet.size() : 259;
    if (n2) memcpy(out->szNetworkProvider, tnet.data(), n2 * sizeof(WCHAR));
    out->dwAttributes = tattrs;
    out->csidl = tcsidl;
    if (!tt_poke_copy(ppfti, out.get(), sizeof(*out))) {
        if (out->pidlTargetFolder) tt_CoTaskMemFree(out->pidlTargetFolder);
        return E_POINTER;
    }
    return S_OK;
}

ShellFolderIcon::ShellFolderIcon(ShellFolderImpl *owner) : owner_(owner) { owner_->AddRef(); }
ShellFolderIcon::~ShellFolderIcon() { owner_->Release(); }
HRESULT WINAPI ShellFolderIcon::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
HRESULT WINAPI ShellFolderIcon::GetIconOf(const void *pidl, UINT flags, int *pIconIndex)
{
    if (!pIconIndex || !can_write(pIconIndex, sizeof(*pIconIndex))) return E_POINTER;
    if (!pidl || !pidl_size(pidl)) return E_INVALIDARG;
    Loc l = walk(owner_->loc(), pidl);
    if (l.kind == Ns::Invalid) return E_INVALIDARG;
    wstr path;
    if (l.fs_path(path) && !path.empty()) {
        struct { HANDLE icon; int idx; DWORD attrs; WCHAR name[260], type[80]; } fi = {};
        auto info = TT_BUILTIN_FN("shell32", SHGetFileInfoW, UINT_PTR, const WCHAR *, DWORD, void *, UINT, UINT);
        UINT uFlags = 0x4000u /* SHGFI_SYSICONINDEX */ | 0x10u /* SHGFI_USEFILEATTRIBUTES */ | ((flags & 1u /* GIL_OPENICON */) ? 2u /* SHGFI_OPENICON */ : 0u);
        DWORD fa = (l.kind == Ns::Fs && !l.file) ? A_DIR : 0x80u;
        if (info && info(path.c_str(), fa, &fi, sizeof fi, uFlags)) {
            *pIconIndex = fi.idx;
            return S_OK;
        }
    }
    *pIconIndex = (l.kind == Ns::Fs && l.file) ? 0 : ((flags & 1u) ? 4 : 3);
    return S_OK;
}

ShellFolderNameLimits::ShellFolderNameLimits(ShellFolderImpl *owner) : owner_(owner) { owner_->AddRef(); }
ShellFolderNameLimits::~ShellFolderNameLimits() { owner_->Release(); }
HRESULT WINAPI ShellFolderNameLimits::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
HRESULT WINAPI ShellFolderNameLimits::GetValidCharacters(WCHAR **validchars, WCHAR **invalidchars)
{
    if (validchars) {
        if (!can_write(validchars, sizeof(*validchars))) return E_POINTER;
        *validchars = nullptr;
    }
    if (invalidchars) {
        if (!can_write(invalidchars, sizeof(*invalidchars))) return E_POINTER;
        *invalidchars = nullptr;
        static const char16_t kInv[] = u"\\/:*?\"<>|";
        WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(sizeof(kInv));
        if (!p) return E_OUTOFMEMORY;
        memcpy(p, kInv, sizeof(kInv));
        *invalidchars = p;
    }
    return S_OK;
}
HRESULT WINAPI ShellFolderNameLimits::GetMaxLength(const WCHAR *name, int *max_length)
{
    if (!max_length || !can_write(max_length, sizeof(*max_length))) return E_POINTER;
    (void)name;
    wstr dir;
    int lim = 255;
    if (owner_->loc().fs_path(dir) && !dir.empty()) {
        int base = (int)dir.size() + (dir.back() == u'\\' ? 0 : 1);
        lim = 259 - base;
        if (lim < 1) lim = 255;
    }
    *max_length = lim;
    return S_OK;
}

} // namespace

IShellFolder2_s32 *new_folder(const Pidl &abs) { return new (std::nothrow) ShellFolderImpl(abs); }

} // namespace tt_shell

static HRESULT create_my_computer(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
    auto *sf = tt_shell::new_folder(tt_shell::pidl_for_virtual(CLSID_MyComputer_));
    if (!sf) return E_OUTOFMEMORY;
    HRESULT hr = sf->QueryInterface(g, out);
    sf->Release();
    return hr;
}
TT_COM_CLASS(MyComputer, CLSID_MyComputer_, create_my_computer)
