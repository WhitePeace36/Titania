/*
 * p2_web_script_classes: All 59 P2-2 launcher web / XML / scripting COM classes across 11 DLLs:
 *   - scrrun (10):       Dictionary, FileSystemObject, TextStream, Drive, Drives, File, Files, Folder, Folders, Encoder
 *   - wshom.ocx (5):     WshShell, IWshShell_Class, WshNetwork, IWshNetwork_Class, WshExec
 *   - vbscript (7):      VBScript, VBScriptAuthor, VBScriptEncode, VBScriptRegExp, Match, MatchCollection, SubMatches
 *   - jscript (3):       JScript, JScriptAuthor, JScriptEncode
 *   - msscript.ocx (6):  ScriptControl, Module, Modules, Procedure, Procedures, Error
 *   - msxml3 (13):       SAXXMLReader, SAXXMLReader30, MXXMLWriter, MXXMLWriter30, MXHTMLWriter, MXHTMLWriter30,
 *                        MXNamespaceManager, SAXAttributes, SAXAttributes30, XMLParser, XMLParser26, XMLParser30, XMLView
 *   - msxml6 (6):        SAXXMLReader60, MXXMLWriter60, MXHTMLWriter60, MXNamespaceManager60, SAXAttributes60,
 *                        FreeThreadedXMLHTTP60
 *   - itss (4):          ITSProtocol, ITStorage, MSFSStore, MSITStore
 *   - hhctrl.ocx (3):    HHCtrl, OldHHCtrl1, OldHHCtrl2
 *   - scrobj (1):        TypeLib
 *   - infosoft (1):      wb_Neutral
 *
 * All COM interfaces and classes live inside `namespace tt_p2_web_script` (never anonymous namespace)
 * with no virtual destructors, atomic refcounts, tear-off secondary interfaces preserving canonical
 * IUnknown identity, and strict guest pointer probing.
 */
#include "titania.h"
#include "com.h"
#include "oleauto.h"
#include "oaidl.h"
#include "p2_web_ifaces.h"
#include "fingerprint.h"
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <regex.h>
#include <pthread.h>
#include <sys/stat.h>
#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>
#include <memory>
#include <new>
#include <cmath>
#include <ctime>
#include <algorithm>

bool tt_host_protected(const WCHAR *dir);   /* shell_fileop.cpp: a folder no recursive delete empties ($HOME, the host's /, ...) */

extern void tt_com_register_progid(const char *progid, const GUID *clsid);
extern void tt_com_register_class_object(const GUID *clsid, tt_com_factory get_obj);
extern HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
extern HRESULT tt_msxml_read_stream(tt::IUnknown *u, std::string *out);
extern HRESULT tt_p2_mshtml_create_xmlview(const GUID &iid, void **out);

namespace tt_p2_web_script {

using tt::IUnknown;

/* ================================================================== Constants & HRESULTs */

static constexpr HRESULT CLASS_E_NOAGGREGATION_     = (HRESULT)0x80040110;
static constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111;
static constexpr HRESULT DV_E_DVASPECT_             = (HRESULT)0x8004006B;
static constexpr HRESULT CONNECT_E_NOCONNECTION_    = (HRESULT)0x80040200;
static constexpr HRESULT CTL_E_SUBSCRIPT_RANGE_     = (HRESULT)0x800A0009;
static constexpr HRESULT CTL_E_BADFILEMODE_         = (HRESULT)0x800A0036;
static constexpr HRESULT CTL_E_FILENOTFOUND_        = (HRESULT)0x800A0035;
static constexpr HRESULT CTL_E_FILEALREADYEXISTS_   = (HRESULT)0x800A003A;
static constexpr HRESULT CTL_E_ENDOFFILE_           = (HRESULT)0x800A003E;
static constexpr HRESULT CTL_E_PATHNOTFOUND_        = (HRESULT)0x800A004C;
static constexpr HRESULT CTL_E_KEY_ALREADY_EXISTS_  = (HRESULT)0x800A01C9;
static constexpr HRESULT CTL_E_ELEMENT_NOT_FOUND_   = (HRESULT)0x800A802B;
static constexpr HRESULT TYPE_E_ELEMENTNOTFOUND_    = (HRESULT)0x8002802B;
static constexpr HRESULT E_UNEXPECTED_              = (HRESULT)0x8000FFFF;
static constexpr HRESULT E_ACCESSDENIED_            = (HRESULT)0x80070005;
static constexpr HRESULT INET_E_DEFAULT_ACTION_     = (HRESULT)0x800C0011;
static constexpr HRESULT DISP_E_BADPARAMCOUNT_      = (HRESULT)0x8002000E;

static constexpr WORD DISPATCH_METHOD_         = 0x1;
static constexpr WORD DISPATCH_PROPERTYGET_    = 0x2;
static constexpr WORD DISPATCH_PROPERTYPUT_    = 0x4;
static constexpr WORD DISPATCH_PROPERTYPUTREF_ = 0x8;

static constexpr size_t kMaxGuestStr   = 1u << 20;  /* 1M WCHARs */
static constexpr size_t kMaxXmlBytes   = 64u << 20; /* 64 MiB XML cap */
static constexpr size_t kMaxReplaceOut = 32u << 20; /* 32 MiB regex replace cap */

/* ================================================================== IIDs */

TT_GUID(IID_IClassFactory_,            0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDispatch_,                0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeInfo_,                0x00020401, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeComp_,                0x00020403, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumVARIANT_,             0x00020404, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IProvideClassInfo_,        0xB196B283, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IConnectionPointContainer_,0xB196B284, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IConnectionPoint_,         0xB196B286, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IOleControl_,              0xB196B288, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IPropertyNotifySink_,      0x9BFBBC02, 0xEFF1, 0x101A, 0x84, 0xED, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(DIID_DScriptControlSource_,    0x8B167D60, 0x8605, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(IID_IOleObject_,               0x00000112, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStreamInit_,       0x7FD52380, 0x4E07, 0x101B, 0xAE, 0x2D, 0x08, 0x00, 0x2B, 0x2E, 0xC7, 0x13);
TT_GUID(IID_IQuickActivate_,           0xCF51ED10, 0x62FE, 0x11CF, 0xBF, 0x86, 0x00, 0xA0, 0xC9, 0x03, 0x48, 0x36);
TT_GUID(IID_IViewObject_,              0x0000010D, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IViewObject2_,             0x00000127, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IViewObjectEx_,            0x3AF24292, 0x0C96, 0x11CE, 0xA0, 0xCF, 0x00, 0xAA, 0x00, 0x60, 0x0A, 0xB8);
TT_GUID(IID_IPointerInactive_,         0x55980BA0, 0x35AA, 0x11CF, 0xB6, 0x71, 0x00, 0xAA, 0x00, 0x4C, 0xD6, 0xD8);
TT_GUID(IID_IDispatchEx_,              0xA6EF9860, 0xC720, 0x11D0, 0x93, 0x37, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9);
TT_GUID(IID_IVariantChangeType_,       0xA6EF9862, 0xC720, 0x11D0, 0x93, 0x37, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9);
TT_GUID(SID_VariantConversion_,        0x1F101481, 0xBCCD, 0x11D0, 0x93, 0x36, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9);
TT_GUID(SID_GetCaller_,                0x4717CC40, 0xBCB9, 0x11D0, 0x93, 0x36, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9);
TT_GUID(IID_IServiceProvider_,         0x6D5140C1, 0x7436, 0x11CE, 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA);
TT_GUID(IID_IActiveScriptSite_,        0xDB01A1E3, 0xA42B, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
TT_GUID(IID_IActiveScriptError_,       0xEAE1BA61, 0xA4ED, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
TT_GUID(IID_IScriptTypeInfo_,          0xC59C6B12, 0xF6C1, 0x11CF, 0x88, 0x35, 0x00, 0xA0, 0xC9, 0x11, 0xE8, 0xB2);
TT_GUID(IID_IObjectSafety_,            0xCB5BDC81, 0x93C1, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
TT_GUID(IID_ISequentialStream_,        0x0C733A30, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IStream_,                  0x0000000C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_,                 0x0000010C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile_,             0x0000010B, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IParseDisplayName_,        0x0000011A, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellLinkW_,              0x000214F9, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ShellLink_,              0x00021401, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* scrrun IIDs */
TT_GUID(IID_IDictionary_,              0x42C642C1, 0x97E1, 0x11CF, 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F);
TT_GUID(IID_IDrive_,                   0xC7C3F5A0, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(IID_IDriveCollection_,         0xC7C3F5A1, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(IID_ITextStream_,              0x53BAD8C1, 0xE718, 0x11CF, 0x89, 0x3D, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28);
TT_GUID(IID_IFile_,                    0xC7C3F5A4, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(IID_IFileCollection_,          0xC7C3F5A5, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(IID_IFolder_,                  0xC7C3F5A2, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(IID_IFolderCollection_,        0xC7C3F5A3, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(IID_IFileSystem_,              0x0AB5A3D0, 0xE5B6, 0x11D0, 0xAB, 0xF5, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(IID_IFileSystem3_,             0x2A0B9D10, 0x4B87, 0x11D3, 0xA9, 0x7A, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(IID_IScriptEncoder_,           0xAADC65F6, 0xCFF1, 0x11D1, 0xB7, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0xB0, 0x85);

/* wshom.ocx IIDs */
TT_GUID(IID_IWshCollection_,           0xF935DC27, 0x1CF0, 0x11D0, 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B);
TT_GUID(IID_IWshEnvironment_,          0xF935DC29, 0x1CF0, 0x11D0, 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B);
TT_GUID(IID_IWshExec_,                 0x08FED190, 0xBE19, 0x11D3, 0xA2, 0x8B, 0x00, 0x10, 0x4B, 0xD3, 0x50, 0x90);
TT_GUID(IID_IWshShortcut_,             0xF935DC23, 0x1CF0, 0x11D0, 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B);
TT_GUID(IID_IWshShell_,                0xF935DC21, 0x1CF0, 0x11D0, 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B);
TT_GUID(IID_IWshShell2_,               0x24BE5A30, 0xEDFE, 0x11D2, 0xB9, 0x33, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(IID_IWshShell3_,               0x41904400, 0xBE18, 0x11D3, 0xA2, 0x8B, 0x00, 0x10, 0x4B, 0xD3, 0x50, 0x90);
TT_GUID(IID_IWshNetwork_,              0xF935DC25, 0x1CF0, 0x11D0, 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B);
TT_GUID(IID_IWshNetwork2_,             0x24BE5A31, 0xEDFE, 0x11D2, 0xB9, 0x33, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);

/* vbscript / jscript / ActiveScript IIDs */
TT_GUID(IID_IRegExp_,                  0x3F4DACA0, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(IID_IRegExp2_,                 0x3F4DACB0, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(IID_IMatch_,                   0x3F4DACA1, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(IID_IMatch2_,                  0x3F4DACB1, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(IID_IMatchCollection_,         0x3F4DACA2, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(IID_IMatchCollection2_,        0x3F4DACB2, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(IID_ISubMatches_,              0x3F4DACB3, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(IID_IActiveScript_,            0xBB1A2AE1, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
#if TT_64
TT_GUID(IID_IActiveScriptParse_,       0xC7EF7658, 0xE1EE, 0x480E, 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17);
TT_GUID(IID_IActiveScriptParseProc_,   0xC64713B6, 0xE029, 0x4CC5, 0x92, 0x00, 0x43, 0x8B, 0x72, 0x89, 0x0B, 0x6A);
TT_GUID(IID_IActiveScriptParseProc2_,  0xFE7C4271, 0x210C, 0x448D, 0x9F, 0x54, 0x76, 0xDA, 0xB7, 0x04, 0x7B, 0x28);
#else
TT_GUID(IID_IActiveScriptParse_,       0xBB1A2AE2, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
TT_GUID(IID_IActiveScriptParseProc_,   0xAA5B6A80, 0xB834, 0x11D0, 0x93, 0x2F, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9);
TT_GUID(IID_IActiveScriptParseProc2_,  0x71EE5B20, 0xFB04, 0x11D1, 0xB3, 0xA8, 0x00, 0xA0, 0xC9, 0x11, 0xE8, 0xB2);
#endif
TT_GUID(IID_IActiveScriptProperty_,    0x4954E0D0, 0xFBC7, 0x11D1, 0x84, 0x10, 0x00, 0x60, 0x08, 0xC3, 0xFB, 0xFC);
TT_GUID(IID_IActiveScriptGC_,          0x6AA2C4A0, 0x2B53, 0x11D4, 0xA2, 0xA0, 0x00, 0x10, 0x4B, 0xD3, 0x50, 0x90);

/* msscript.ocx IIDs */
TT_GUID(IID_IScriptProcedure_,         0x70841C73, 0x067D, 0x11D0, 0x95, 0xD8, 0x00, 0xA0, 0x24, 0x63, 0xAB, 0x28);
TT_GUID(IID_IScriptProcedureColl_,     0x70841C71, 0x067D, 0x11D0, 0x95, 0xD8, 0x00, 0xA0, 0x24, 0x63, 0xAB, 0x28);
TT_GUID(IID_IScriptModule_,            0x70841C70, 0x067D, 0x11D0, 0x95, 0xD8, 0x00, 0xA0, 0x24, 0x63, 0xAB, 0x28);
TT_GUID(IID_IScriptModuleColl_,        0x70841C6F, 0x067D, 0x11D0, 0x95, 0xD8, 0x00, 0xA0, 0x24, 0x63, 0xAB, 0x28);
TT_GUID(IID_IScriptError_,             0x70841C78, 0x067D, 0x11D0, 0x95, 0xD8, 0x00, 0xA0, 0x24, 0x63, 0xAB, 0x28);
TT_GUID(IID_IScriptControl_,           0x0E59F1D3, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);

/* msxml3 / msxml6 IIDs */
TT_GUID(IID_ISAXAttributes_,           0xF078ABE1, 0x45D2, 0x4832, 0x91, 0xEA, 0x44, 0x66, 0xCE, 0x2F, 0x25, 0xC9);
TT_GUID(IID_IMXAttributes_,            0xF10D27CC, 0x3EC0, 0x415C, 0x8E, 0xD8, 0x77, 0xAB, 0x1C, 0x5E, 0x72, 0x62);
TT_GUID(IID_ISAXContentHandler_,       0x1545CDFA, 0x9E4E, 0x4497, 0xA8, 0xA4, 0x2B, 0xF7, 0xD0, 0x11, 0x2C, 0x44);
TT_GUID(IID_ISAXErrorHandler_,         0xA60511C4, 0xCCF5, 0x479E, 0x98, 0xA3, 0xDC, 0x8D, 0xC5, 0x45, 0xB7, 0xD0);
TT_GUID(IID_ISAXXMLReader_,            0xA4F96ED0, 0xF829, 0x476E, 0x81, 0xC0, 0xCD, 0xC7, 0xBD, 0x2A, 0x08, 0x02);
TT_GUID(IID_IMXReaderControl_,         0x808F4E35, 0x8D5A, 0x4FBE, 0x84, 0x66, 0x33, 0xA4, 0x12, 0x79, 0xED, 0x30);
TT_GUID(IID_IMXWriter_,                0x4D7FF4BA, 0x1565, 0x4EA8, 0x94, 0xE1, 0x6E, 0x72, 0x4A, 0x46, 0xF9, 0x8D);
TT_GUID(IID_IMXNamespaceManager_,      0xC90352F6, 0x643C, 0x4FBC, 0xBB, 0x23, 0xE9, 0x96, 0xEB, 0x2D, 0x51, 0xFD);
TT_GUID(IID_IVBMXNamespaceManager_,    0xC90352F5, 0x643C, 0x4FBC, 0xBB, 0x23, 0xE9, 0x96, 0xEB, 0x2D, 0x51, 0xFD);
TT_GUID(IID_IXMLNodeSource_,           0xD242361D, 0x51A0, 0x11D2, 0x9C, 0xAF, 0x00, 0x60, 0xB0, 0xEC, 0x3D, 0x39);
TT_GUID(IID_IXMLParser_,               0xD242361E, 0x51A0, 0x11D2, 0x9C, 0xAF, 0x00, 0x60, 0xB0, 0xEC, 0x3D, 0x39);
TT_GUID(IID_IXMLHTTPRequest2_,         0xE5D37DC0, 0x552A, 0x4D52, 0x9C, 0xC0, 0xA1, 0x4D, 0x54, 0x6F, 0xBD, 0x04);
TT_GUID(IID_IXMLHTTPRequest3_,         0xA1C9FEEE, 0x0617, 0x4F23, 0x9D, 0x58, 0x89, 0x61, 0xEA, 0x43, 0x56, 0x7C);

/* itss / hhctrl / scrobj / infosoft IIDs */
TT_GUID(IID_IITStorage_,               0x88CC31DE, 0x27AB, 0x11D0, 0x9D, 0xF9, 0x00, 0xA0, 0xC9, 0x22, 0xE6, 0xEC);
TT_GUID(IID_IInternetProtocolRoot_,    0x79EAC9E3, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetProtocol_,        0x79EAC9E4, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetProtocolInfo_,    0x79EAC9EC, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IHHCtrl_,                  0xADB880A1, 0xD8FF, 0x11CF, 0x93, 0x77, 0x00, 0xAA, 0x00, 0x3B, 0x7A, 0x11);
TT_GUID(IID_IGenScriptletTLib_,        0x2DE0A190, 0xA1A4, 0x11D1, 0xB3, 0x82, 0x00, 0xA0, 0xC9, 0x11, 0xE8, 0xB2);
TT_GUID(IID_IWordBreaker_,             0xD53552C8, 0x77E3, 0x101A, 0xB5, 0x52, 0x08, 0x00, 0x2B, 0x33, 0xB0, 0xE6);

/* ================================================================== All 59 CLSIDs */

/* scrrun (10) */
TT_GUID(CLSID_Dictionary_,             0xEE09B103, 0x97E0, 0x11CF, 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F);
TT_GUID(CLSID_Drive_,                  0xC7C3F5B1, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(CLSID_Drives_,                 0xC7C3F5B2, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(CLSID_Encoder_,                0x32DA2B15, 0xCFED, 0x11D1, 0xB7, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0xB0, 0x85);
TT_GUID(CLSID_File_,                   0xC7C3F5B5, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(CLSID_FileSystemObject_,       0x0D43FE01, 0xF093, 0x11CF, 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28);
TT_GUID(CLSID_Files_,                  0xC7C3F5B6, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(CLSID_Folder_,                 0xC7C3F5B3, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(CLSID_Folders_,                0xC7C3F5B4, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
TT_GUID(CLSID_TextStream_,             0x0BB02EC0, 0xEF49, 0x11CF, 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28);

/* wshom.ocx (5) */
TT_GUID(CLSID_IWshNetwork_Class_,      0xF935DC26, 0x1CF0, 0x11D0, 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B);
TT_GUID(CLSID_IWshShell_Class_,        0xF935DC22, 0x1CF0, 0x11D0, 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B);
TT_GUID(CLSID_WshExec_,                0x08FED191, 0xBE19, 0x11D3, 0xA2, 0x8B, 0x00, 0x10, 0x4B, 0xD3, 0x50, 0x90);
TT_GUID(CLSID_WshNetwork_,             0x093FF999, 0x1EA0, 0x4079, 0x95, 0x25, 0x96, 0x14, 0xC3, 0x50, 0x4B, 0x74);
TT_GUID(CLSID_WshShell_,               0x72C24DD5, 0xD70A, 0x438B, 0x8A, 0x42, 0x98, 0x42, 0x4B, 0x88, 0xAF, 0xB8);

/* vbscript (7) */
TT_GUID(CLSID_Match_,                  0x3F4DACA5, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(CLSID_MatchCollection_,        0x3F4DACA6, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(CLSID_SubMatches_,             0x3F4DACC0, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
TT_GUID(CLSID_VBScript_,               0xB54F3741, 0x5B07, 0x11CF, 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8);
TT_GUID(CLSID_VBScriptAuthor_,         0xB54F3742, 0x5B07, 0x11CF, 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8);
TT_GUID(CLSID_VBScriptEncode_,         0xB54F3743, 0x5B07, 0x11CF, 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8);
TT_GUID(CLSID_VBScriptRegExp_,         0x3F4DACA4, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);

/* jscript (3) */
TT_GUID(CLSID_JScript_,                0xF414C260, 0x6AC0, 0x11CF, 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58);
TT_GUID(CLSID_JScriptAuthor_,          0xF414C261, 0x6AC0, 0x11CF, 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58);
TT_GUID(CLSID_JScriptEncode_,          0xF414C262, 0x6AC0, 0x11CF, 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58);

/* msscript.ocx (6) */
TT_GUID(CLSID_ScriptError_,            0x0E59F1DE, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);
TT_GUID(CLSID_ScriptModule_,           0x0E59F1DC, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);
TT_GUID(CLSID_ScriptModules_,          0x0E59F1DD, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);
TT_GUID(CLSID_ScriptProcedure_,        0x0E59F1DA, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);
TT_GUID(CLSID_ScriptProcedures_,       0x0E59F1DB, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);
TT_GUID(CLSID_ScriptControl_,          0x0E59F1D5, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);

/* msxml3 (13) */
TT_GUID(CLSID_MXHTMLWriter_,           0xA4C23EC3, 0x6B70, 0x4466, 0x91, 0x27, 0x55, 0x00, 0x77, 0x23, 0x99, 0x78);
TT_GUID(CLSID_MXHTMLWriter30_,         0x853D1540, 0xC1A7, 0x4AA9, 0xA2, 0x26, 0x4D, 0x3B, 0xD3, 0x01, 0x14, 0x6D);
TT_GUID(CLSID_MXNamespaceManager_,     0x88D969D5, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);
TT_GUID(CLSID_MXXMLWriter_,            0xFC220AD8, 0xA72A, 0x4EE8, 0x92, 0x6E, 0x0B, 0x7A, 0xD1, 0x52, 0xA0, 0x20);
TT_GUID(CLSID_MXXMLWriter30_,          0x3D813DFE, 0x6C91, 0x4A4E, 0x8F, 0x41, 0x04, 0x34, 0x6A, 0x84, 0x1D, 0x9C);
TT_GUID(CLSID_SAXAttributes_,          0x4DD441AD, 0x526D, 0x4A77, 0x9F, 0x1B, 0x98, 0x41, 0xED, 0x80, 0x2F, 0xB0);
TT_GUID(CLSID_SAXAttributes30_,        0x3E784A01, 0xF3AE, 0x4DC0, 0x93, 0x54, 0x95, 0x26, 0xB9, 0x37, 0x0E, 0xBA);
TT_GUID(CLSID_SAXXMLReader_,           0x079AA557, 0x4A18, 0x424A, 0x8E, 0xEE, 0xE3, 0x9F, 0x0A, 0x8D, 0x41, 0xB9);
TT_GUID(CLSID_SAXXMLReader30_,         0x3124C396, 0xFB13, 0x4836, 0xA6, 0xAD, 0x13, 0x17, 0xF1, 0x71, 0x36, 0x88);
TT_GUID(CLSID_XMLParser_,              0xF5078F19, 0xC551, 0x11D3, 0x89, 0xB9, 0x00, 0x00, 0xF8, 0x1F, 0xE2, 0x21);
TT_GUID(CLSID_XMLParser26_,            0xF5078F20, 0xC551, 0x11D3, 0x89, 0xB9, 0x00, 0x00, 0xF8, 0x1F, 0xE2, 0x21);
TT_GUID(CLSID_XMLParser30_,            0xF5078F31, 0xC551, 0x11D3, 0x89, 0xB9, 0x00, 0x00, 0xF8, 0x1F, 0xE2, 0x21);
TT_GUID(CLSID_XMLView_,                0x48123BC4, 0x99D9, 0x11D1, 0xA6, 0xB3, 0x00, 0xC0, 0x4F, 0xD9, 0x15, 0x55);

/* msxml6 (6) */
TT_GUID(CLSID_FreeThreadedXMLHTTP60_,  0x88D96A09, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);
TT_GUID(CLSID_MXHTMLWriter60_,         0x88D96A10, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);
TT_GUID(CLSID_MXNamespaceManager60_,   0x88D96A11, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);
TT_GUID(CLSID_MXXMLWriter60_,          0x88D96A0F, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);
TT_GUID(CLSID_SAXAttributes60_,        0x88D96A0E, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);
TT_GUID(CLSID_SAXXMLReader60_,         0x88D96A0C, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);

/* itss (4) */
TT_GUID(CLSID_ITSProtocol_,            0x9D148291, 0xB9C8, 0x11D0, 0xA4, 0xCC, 0x00, 0x00, 0xF8, 0x01, 0x49, 0xF6);
TT_GUID(CLSID_ITStorage_,              0x5D02926A, 0x212E, 0x11D0, 0x9D, 0xF9, 0x00, 0xA0, 0xC9, 0x22, 0xE6, 0xEC);
TT_GUID(CLSID_MSFSStore_,              0xD54EEE56, 0xAAAB, 0x11D0, 0x9E, 0x1D, 0x00, 0xA0, 0xC9, 0x22, 0xE6, 0xEC);
TT_GUID(CLSID_MSITStore_,              0x9D148290, 0xB9C8, 0x11D0, 0xA4, 0xCC, 0x00, 0x00, 0xF8, 0x01, 0x49, 0xF6);

/* hhctrl.ocx (3) */
TT_GUID(CLSID_HHCtrl_,                 0x52A2AAAE, 0x085D, 0x4187, 0x97, 0xEA, 0x8C, 0x30, 0xDB, 0x99, 0x04, 0x36);
TT_GUID(CLSID_OldHHCtrl1_,             0xADB880A6, 0xD8FF, 0x11CF, 0x93, 0x77, 0x00, 0xAA, 0x00, 0x3B, 0x7A, 0x11);
TT_GUID(CLSID_OldHHCtrl2_,             0x41B23C28, 0x488E, 0x4E5C, 0xAC, 0xE2, 0xBB, 0x0B, 0xBA, 0xBE, 0x99, 0xE8);

/* scrobj (1) */
TT_GUID(CLSID_ScriptletTypeLib_,       0x06290BD5, 0x48AA, 0x11D2, 0x84, 0x32, 0x00, 0x60, 0x08, 0xC3, 0xFB, 0xFC);

/* infosoft (1) */
TT_GUID(CLSID_wb_Neutral_,             0x369647E0, 0x17B0, 0x11CE, 0x99, 0x50, 0x00, 0xAA, 0x00, 0x4B, 0xBB, 0x1F);

/* ================================================================== Helpers */

template <typename Fn>
static inline Fn lookup_fn(const char *dll, const char *name)
{
    return reinterpret_cast<Fn>(tt_builtin_lookup(dll, name));
}

/* Host-refcounted holders for guest COM pointers & VARIANTs so snapshotting under a mutex
 * NEVER invokes guest AddRef/Release/VariantCopy/VariantClear while a lock is held and NEVER
 * races with concurrent replacement/Release (eliminates get+AddRef UAF races). */
template <typename T>
struct GuestRef {
    LONG refs_ = 1;
    T *ptr_ = nullptr;
    explicit GuestRef(T *p) : ptr_(p) {} /* adopts caller's AddRef */
    void grab() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    void drop()
    {
        if (__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL) == 0) {
            T *p = ptr_;
            delete this;
            if (p) p->Release();
        }
    }
};

template <typename T>
struct ComHolder {
    T *ptr;
    explicit ComHolder(T *p) : ptr(p) {} /* adopts caller's AddRef'd reference */
    ~ComHolder() { if (ptr) ptr->Release(); }
};

template <typename T>
using ComBox = std::shared_ptr<ComHolder<T>>;

template <typename T>
static ComBox<T> adopt_com(T *p)
{
    return p ? std::make_shared<ComHolder<T>>(p) : ComBox<T>();
}

struct VarHolder {
    VARIANT v;
    explicit VarHolder(VARIANT adopted) : v(adopted) {}
    ~VarHolder() { tt_VariantClear(&v); }
};
using VarBox = std::shared_ptr<VarHolder>;

static VarBox adopt_var(VARIANT v)
{
    return std::make_shared<VarHolder>(v);
}

static inline bool probe_com_vtable(const void *p, size_t min_slots)
{
    if (!p || !tt_mem_readable(p, sizeof(void *))) return false;
    const void *vtbl = nullptr;
    memcpy(&vtbl, p, sizeof(void *));
    if (!vtbl) return false;
    size_t bytes = 0;
    if (!tt::checked_mul(min_slots, sizeof(void *), &bytes) || !tt_mem_readable(vtbl, bytes)) return false;
    const void *const *slots = static_cast<const void *const *>(vtbl);
    for (size_t i = 0; i < min_slots; i++) {
        if (!slots[i]) return false;
    }
    return true;
}

static inline bool probe_com_ptr(const void *p)
{
    return probe_com_vtable(p, 3);
}

static inline bool probe_qi_args(const GUID *p, void **out, HRESULT *fail_hr)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) {
        *fail_hr = E_POINTER;
        return false;
    }
    *out = nullptr;
    if (!p || !tt_mem_readable(p, sizeof(GUID))) {
        *fail_hr = E_INVALIDARG;
        return false;
    }
    return true;
}

static bool safe_read_wstr(const WCHAR *s, std::u16string *out, bool allow_null = true)
{
    out->clear();
    if (!s) return allow_null;
    size_t len = 0;
    if (!tt_safe_wcsnlen(s, kMaxGuestStr, &len) || len >= kMaxGuestStr) return false;
    out->assign(reinterpret_cast<const char16_t *>(s), len);
    return true;
}

static bool safe_read_wstr_len(const WCHAR *s, int n, std::u16string *out)
{
    out->clear();
    if (n == 0) return true;
    if (!s) return false;
    if (n == -1) return safe_read_wstr(s, out, false);
    if (n < 0) return false;
    if ((size_t)n > kMaxGuestStr) return false;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes)) return false;
    if (!tt_mem_readable(s, bytes)) return false;
    out->assign(reinterpret_cast<const char16_t *>(s), (size_t)n);
    return true;
}

static std::string u16_to_utf8(const std::u16string &w)
{
    if (w.empty()) return std::string();
    char *u = tt_w2u(reinterpret_cast<const WCHAR *>(w.data()), (int)w.size());
    if (!u) return std::string();
    std::string r(u);
    free(u);
    return r;
}

static std::u16string utf8_to_u16(const std::string &s)
{
    if (s.empty()) return std::u16string();
    WCHAR *w = tt_u2w(s.data(), (int)s.size());
    if (!w) return std::u16string();
    std::u16string r(reinterpret_cast<const char16_t *>(w), tt_wcslen(w));
    free(w);
    return r;
}

static std::u16string ascii_to_u16(const char *s)
{
    std::u16string r;
    if (!s) return r;
    while (*s) r.push_back((char16_t)(unsigned char)*s++);
    return r;
}

static BSTR alloc_bstr(const std::u16string &w)
{
    return tt_SysAllocStringLen(reinterpret_cast<const WCHAR *>(w.data()), (UINT)w.size());
}

static BSTR alloc_bstr_utf8(const std::string &s)
{
    std::u16string w = utf8_to_u16(s);
    return alloc_bstr(w);
}

static bool ascii_ieq(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char16_t)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

static bool ascii_ieq_cstr(const std::u16string &a, const char *b)
{
    size_t i = 0;
    for (; b[i] && i < a.size(); i++) {
        char16_t ca = a[i];
        char16_t cb = (char16_t)(unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char16_t)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return b[i] == 0 && i == a.size();
}

static HRESULT variant_to_u16(const VARIANT *v, std::u16string *out)
{
    if (!v || !tt_mem_readable(v, sizeof(VARIANT))) return E_INVALIDARG;
    VARIANT src = *v;
    if ((src.vt & VT_BYREF) && (src.vt & VT_TYPEMASK) == VT_VARIANT) {
        if (!src.pvarVal || !tt_mem_readable(src.pvarVal, sizeof(VARIANT))) return E_INVALIDARG;
        src = *src.pvarVal;
    }
    if (src.vt == VT_EMPTY || src.vt == VT_NULL) { out->clear(); return S_OK; }
    if (src.vt == VT_BSTR) {
        return safe_read_wstr(src.bstrVal, out, true) ? S_OK : E_INVALIDARG;
    }
    VARIANT tmp;
    tt_VariantInit(&tmp);
    HRESULT hr = tt_VariantChangeType(&tmp, &src, 0, VT_BSTR);
    if (hr < 0) return hr;
    bool ok = safe_read_wstr(tmp.bstrVal, out, true);
    tt_VariantClear(&tmp);
    return ok ? S_OK : E_INVALIDARG;
}

static HRESULT variant_to_i4(const VARIANT *v, LONG *out)
{
    if (!v || !tt_mem_readable(v, sizeof(VARIANT))) return E_INVALIDARG;
    VARIANT src = *v;
    if ((src.vt & VT_BYREF) && (src.vt & VT_TYPEMASK) == VT_VARIANT) {
        if (!src.pvarVal || !tt_mem_readable(src.pvarVal, sizeof(VARIANT))) return E_INVALIDARG;
        src = *src.pvarVal;
    }
    VARIANT tmp;
    tt_VariantInit(&tmp);
    HRESULT hr = tt_VariantChangeType(&tmp, &src, 0, VT_I4);
    if (hr < 0) return hr;
    *out = tmp.lVal;
    tt_VariantClear(&tmp);
    return S_OK;
}

static HRESULT deref_variant(const VARIANT *v, VARIANT *out)
{
    if (!v || !tt_mem_readable(v, sizeof(VARIANT))) return E_INVALIDARG;
    VARIANT cur = *v;
    int depth = 0;
    while ((cur.vt & VT_BYREF) && (cur.vt & VT_TYPEMASK) == VT_VARIANT && depth < 4) {
        if (!cur.pvarVal || !tt_mem_readable(cur.pvarVal, sizeof(VARIANT))) return E_INVALIDARG;
        cur = *cur.pvarVal;
        depth++;
    }
    *out = cur;
    return S_OK;
}

/* Unwraps any VT_BYREF (probing the pointee) into a non-owning by-value VARIANT. */
static HRESULT unwrap_byref_readonly(const VARIANT *src, VARIANT *out)
{
    VARIANT cur;
    HRESULT hr = deref_variant(src, &cur);
    if (hr < 0) return hr;
    if (!(cur.vt & VT_BYREF)) {
        *out = cur;
        return S_OK;
    }
    if (!cur.byref) return E_INVALIDARG;
    VARTYPE base = (VARTYPE)(cur.vt & ~VT_BYREF);
    tt_VariantInit(out);
    if (base & VT_ARRAY) {
        if (!tt_mem_readable(cur.byref, sizeof(SAFEARRAY *))) return E_INVALIDARG;
        out->vt = base;
        memcpy(&out->parray, cur.byref, sizeof(SAFEARRAY *));
        return S_OK;
    }
    switch (base) {
    case VT_I1: case VT_UI1:
        if (!tt_mem_readable(cur.byref, 1)) return E_INVALIDARG;
        out->vt = base; memcpy(&out->bVal, cur.byref, 1); return S_OK;
    case VT_I2: case VT_UI2: case VT_BOOL:
        if (!tt_mem_readable(cur.byref, 2)) return E_INVALIDARG;
        out->vt = base; memcpy(&out->iVal, cur.byref, 2); return S_OK;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR:
        if (!tt_mem_readable(cur.byref, 4)) return E_INVALIDARG;
        out->vt = base; memcpy(&out->lVal, cur.byref, 4); return S_OK;
    case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_CY:
        if (!tt_mem_readable(cur.byref, 8)) return E_INVALIDARG;
        out->vt = base; memcpy(&out->llVal, cur.byref, 8); return S_OK;
    case VT_DECIMAL:
        if (!tt_mem_readable(cur.byref, sizeof(DECIMAL_))) return E_INVALIDARG;
        memcpy(&out->decVal, cur.byref, sizeof(DECIMAL_));
        out->vt = VT_DECIMAL;
        return S_OK;
    case VT_BSTR:
        if (!tt_mem_readable(cur.byref, sizeof(BSTR))) return E_INVALIDARG;
        out->vt = VT_BSTR;
        memcpy(&out->bstrVal, cur.byref, sizeof(BSTR));
        return S_OK;
    case VT_UNKNOWN: case VT_DISPATCH:
        if (!tt_mem_readable(cur.byref, sizeof(void *))) return E_INVALIDARG;
        out->vt = base;
        memcpy(&out->punkVal, cur.byref, sizeof(void *));
        return S_OK;
    default:
        return E_INVALIDARG;
    }
}

static SAFEARRAY *make_variant_safearray(const std::vector<VARIANT> &items)
{
    auto sacv = lookup_fn<SAFEARRAY *(WINAPI *)(VARTYPE, LONG, ULONG)>("oleaut32", "SafeArrayCreateVector");
    auto sad = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *)>("oleaut32", "SafeArrayDestroy");
    if (!sacv) return nullptr;
    SAFEARRAY *sa = sacv(VT_VARIANT, 0, (ULONG)items.size());
    if (!sa) return nullptr;
    VARIANT *dst = static_cast<VARIANT *>(sa->pvData);
    for (size_t i = 0; i < items.size(); i++) {
        tt_VariantInit(&dst[i]);
        if (tt_VariantCopy(&dst[i], &items[i]) < 0) {
            if (sad) sad(sa);
            return nullptr;
        }
    }
    return sa;
}

/* ================================================================== Generic IEnumVARIANT & Common Interfaces */

struct IEnumVARIANT_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) = 0;
};

struct IProvideClassInfo_ : IUnknown {
    virtual HRESULT WINAPI GetClassInfo(ITypeInfo **ppTI) = 0;
};

class CoclassTypeInfoObj final : public ITypeInfo {
    LONG refs_ = 1;
    GUID clsid_;
    std::u16string name_;
    DWORD typekind_;
    ~CoclassTypeInfoObj() = default;
public:
    CoclassTypeInfoObj(const GUID &clsid, std::u16string name, DWORD typekind = 5 /* TKIND_COCLASS */)
        : clsid_(clsid), name_(std::move(name)), typekind_(typekind) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_ITypeInfo_) {
            AddRef();
            *out = static_cast<ITypeInfo *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **ppTypeAttr) override
    {
        if (!ppTypeAttr || !tt_mem_writable(ppTypeAttr, sizeof(void *))) return E_INVALIDARG;
        *ppTypeAttr = nullptr;
        auto *a = new (std::nothrow) TYPEATTR{};
        if (!a) return E_OUTOFMEMORY;
        a->guid = clsid_;
        a->lcid = 0;
        a->memidConstructor = -1;
        a->memidDestructor = -1;
        a->typekind = typekind_;
        a->cbAlignment = 4;
        *ppTypeAttr = a;
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **ppTComp) override
    {
        if (ppTComp && tt_mem_writable(ppTComp, sizeof(void *))) *ppTComp = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetFuncDesc(UINT, FUNCDESC **ppFuncDesc) override
    {
        if (ppFuncDesc && tt_mem_writable(ppFuncDesc, sizeof(void *))) *ppFuncDesc = nullptr;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetVarDesc(UINT, VARDESC **ppVarDesc) override
    {
        if (ppVarDesc && tt_mem_writable(ppVarDesc, sizeof(void *))) *ppVarDesc = nullptr;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetNames(MEMBERID, BSTR *, UINT, UINT *pcNames) override
    {
        if (pcNames && tt_mem_writable(pcNames, sizeof(UINT))) *pcNames = 0;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *) override { return TYPE_E_ELEMENTNOTFOUND_; }
    HRESULT WINAPI GetImplTypeFlags(UINT, INT *) override { return TYPE_E_ELEMENTNOTFOUND_; }
    HRESULT WINAPI GetIDsOfNames(WCHAR **, UINT, MEMBERID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(void *, MEMBERID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *pBstrName, BSTR *pBstrDoc, DWORD *pdwHelp, BSTR *pBstrHelpFile) override
    {
        if (memid != -1) return TYPE_E_ELEMENTNOTFOUND_;
        if (pBstrDoc && tt_mem_writable(pBstrDoc, sizeof(BSTR))) *pBstrDoc = nullptr;
        if (pdwHelp && tt_mem_writable(pdwHelp, sizeof(DWORD))) *pdwHelp = 0;
        if (pBstrHelpFile && tt_mem_writable(pBstrHelpFile, sizeof(BSTR))) *pBstrHelpFile = nullptr;
        if (pBstrName) {
            if (!tt_mem_writable(pBstrName, sizeof(BSTR))) return E_POINTER;
            *pBstrName = alloc_bstr(name_);
            if (!*pBstrName) return E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *pDll, BSTR *pName, WORD *pOrd) override
    {
        if (pDll && tt_mem_writable(pDll, sizeof(BSTR))) *pDll = nullptr;
        if (pName && tt_mem_writable(pName, sizeof(BSTR))) *pName = nullptr;
        if (pOrd && tt_mem_writable(pOrd, sizeof(WORD))) *pOrd = 0;
        return (HRESULT)0x800288BD /* TYPE_E_BADMODULEKIND */;
    }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ITypeInfo **ppTInfo) override
    {
        if (ppTInfo && tt_mem_writable(ppTInfo, sizeof(void *))) *ppTInfo = nullptr;
        return E_FAIL;
    }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **ppv) override
    {
        if (ppv && tt_mem_writable(ppv, sizeof(void *))) *ppv = nullptr;
        return (HRESULT)0x800288BD;
    }
    HRESULT WINAPI CreateInstance(IUnknown *, const GUID &, void **ppvObj) override
    {
        if (ppvObj && tt_mem_writable(ppvObj, sizeof(void *))) *ppvObj = nullptr;
        return (HRESULT)0x800288BD;
    }
    HRESULT WINAPI GetMops(MEMBERID, BSTR *pBstrMops) override
    {
        if (pBstrMops && tt_mem_writable(pBstrMops, sizeof(BSTR))) *pBstrMops = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **ppTLib, UINT *pIndex) override
    {
        if (ppTLib && tt_mem_writable(ppTLib, sizeof(void *))) *ppTLib = nullptr;
        if (pIndex && tt_mem_writable(pIndex, sizeof(UINT))) *pIndex = 0;
        return E_NOTIMPL;
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *pTypeAttr) override { delete pTypeAttr; }
    void WINAPI ReleaseFuncDesc(FUNCDESC *pFuncDesc) override { delete pFuncDesc; }
    void WINAPI ReleaseVarDesc(VARDESC *pVarDesc) override { delete pVarDesc; }
};

class ProvideClassInfoTearOff final : public IProvideClassInfo_ {
    IUnknown *owner_;
    const GUID *clsid_;
    const char *name_;
public:
    ProvideClassInfoTearOff(IUnknown *o, const GUID *clsid, const char *name)
        : owner_(o), clsid_(clsid), name_(name) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI GetClassInfo(ITypeInfo **ppTI) override
    {
        if (!ppTI || !tt_mem_writable(ppTI, sizeof(void *))) return E_POINTER;
        *ppTI = new (std::nothrow) CoclassTypeInfoObj(*clsid_, ascii_to_u16(name_));
        return *ppTI ? S_OK : E_OUTOFMEMORY;
    }
};

struct IObjectSafety_ : IUnknown {
    virtual HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *pdwSupportedOptions, DWORD *pdwEnabledOptions) = 0;
    virtual HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD dwOptionSetMask, DWORD dwEnabledOptions) = 0;
};

struct ISequentialStream_ : IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};

struct IPersist_ : IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
};

struct IPersistFile_ : IPersist_ {
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(const WCHAR *pszFileName, DWORD dwMode) = 0;
    virtual HRESULT WINAPI Save(const WCHAR *pszFileName, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(const WCHAR *pszFileName) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) = 0;
};

struct IParseDisplayName_ : IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(void *pbc, WCHAR *pszDisplayName, ULONG *pchEaten, void **ppmkOut) = 0;
};

struct IShellLinkW_ : IUnknown {
    virtual HRESULT WINAPI GetPath(WCHAR *file, int cch, void *fd, DWORD flags) = 0;
    virtual HRESULT WINAPI GetIDList(void **pidl) = 0;
    virtual HRESULT WINAPI SetIDList(const void *pidl) = 0;
    virtual HRESULT WINAPI GetDescription(WCHAR *s, int cch) = 0;
    virtual HRESULT WINAPI SetDescription(const WCHAR *s) = 0;
    virtual HRESULT WINAPI GetWorkingDirectory(WCHAR *s, int cch) = 0;
    virtual HRESULT WINAPI SetWorkingDirectory(const WCHAR *s) = 0;
    virtual HRESULT WINAPI GetArguments(WCHAR *s, int cch) = 0;
    virtual HRESULT WINAPI SetArguments(const WCHAR *s) = 0;
    virtual HRESULT WINAPI GetHotkey(WORD *k) = 0;
    virtual HRESULT WINAPI SetHotkey(WORD k) = 0;
    virtual HRESULT WINAPI GetShowCmd(int *c) = 0;
    virtual HRESULT WINAPI SetShowCmd(int c) = 0;
    virtual HRESULT WINAPI GetIconLocation(WCHAR *s, int cch, int *idx) = 0;
    virtual HRESULT WINAPI SetIconLocation(const WCHAR *s, int idx) = 0;
    virtual HRESULT WINAPI SetRelativePath(const WCHAR *s, DWORD reserved) = 0;
    virtual HRESULT WINAPI Resolve(HWND h, DWORD flags) = 0;
    virtual HRESULT WINAPI SetPath(const WCHAR *s) = 0;
};

class VariantEnum final : public IEnumVARIANT_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<VARIANT> items_;
    size_t pos_ = 0;

    ~VariantEnum()
    {
        for (VARIANT &v : items_) tt_VariantClear(&v);
        pthread_mutex_destroy(&mu_);
    }

public:
    explicit VariantEnum(std::vector<VARIANT> &&adopted) : items_(std::move(adopted)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IEnumVARIANT_) {
            AddRef();
            *out = static_cast<IEnumVARIANT_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) override
    {
        if (!rgVar) return E_POINTER;
        if (pCeltFetched) {
            if (!tt_mem_writable(pCeltFetched, sizeof(ULONG))) return E_POINTER;
            *pCeltFetched = 0;
        }
        if (celt == 0) return S_OK;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes) || !tt_mem_writable(rgVar, bytes))
            return E_POINTER;

        /* Snapshot raw VARIANTs under lock? No — items_ is immutable once constructed, only pos_ mutates! */
        size_t start = 0, avail = 0;
        pthread_mutex_lock(&mu_);
        start = pos_;
        avail = (pos_ < items_.size()) ? (items_.size() - pos_) : 0;
        ULONG take = (avail < (size_t)celt) ? (ULONG)avail : celt;
        pos_ += take;
        pthread_mutex_unlock(&mu_);

        ULONG copied = 0;
        for (ULONG i = 0; i < take; i++) {
            tt_VariantInit(&rgVar[i]);
            if (tt_VariantCopy(&rgVar[i], &items_[start + i]) < 0) {
                for (ULONG j = 0; j < copied; j++) tt_VariantClear(&rgVar[j]);
                return E_OUTOFMEMORY;
            }
            copied++;
        }
        if (pCeltFetched) *pCeltFetched = copied;
        return (copied == celt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        pthread_mutex_lock(&mu_);
        size_t avail = (pos_ < items_.size()) ? (items_.size() - pos_) : 0;
        if ((size_t)celt <= avail) {
            pos_ += celt;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        pos_ = items_.size();
        pthread_mutex_unlock(&mu_);
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&mu_);
        pos_ = 0;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = nullptr;
        size_t cur_pos = 0;
        pthread_mutex_lock(&mu_);
        cur_pos = pos_;
        pthread_mutex_unlock(&mu_);

        std::vector<VARIANT> copy;
        copy.reserve(items_.size());
        for (const VARIANT &v : items_) {
            VARIANT c;
            tt_VariantInit(&c);
            if (tt_VariantCopy(&c, &v) < 0) {
                for (VARIANT &x : copy) tt_VariantClear(&x);
                return E_OUTOFMEMORY;
            }
            copy.push_back(c);
        }
        VariantEnum *cl = new (std::nothrow) VariantEnum(std::move(copy));
        if (!cl) {
            for (VARIANT &x : copy) tt_VariantClear(&x);
            *ppEnum = nullptr;
            return E_OUTOFMEMORY;
        }
        cl->pos_ = cur_pos;
        *ppEnum = cl;
        return S_OK;
    }
};

/* Helper for standard IDispatch::GetIDsOfNames over a static name->DISPID table */
struct DispNameEntry {
    const char *name;
    DISPID dispid;
};

static HRESULT lookup_dispids(const DispNameEntry *table, size_t count,
                              WCHAR **rgszNames, UINT cNames, DISPID *rgDispId)
{
    if (cNames == 0) return S_OK;
    size_t nbytes = 0, dbytes = 0;
    if (!rgszNames || !rgDispId ||
        !tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &nbytes) || !tt_mem_readable(rgszNames, nbytes) ||
        !tt::checked_mul((size_t)cNames, sizeof(DISPID), &dbytes) || !tt_mem_writable(rgDispId, dbytes))
        return E_POINTER;
    HRESULT hr = S_OK;
    for (UINT i = 0; i < cNames; i++) {
        rgDispId[i] = -1; /* DISPID_UNKNOWN */
        std::u16string nm;
        if (!safe_read_wstr(rgszNames[i], &nm, false)) {
            hr = DISP_E_UNKNOWNNAME;
            continue;
        }
        bool found = false;
        for (size_t j = 0; j < count; j++) {
            if (ascii_ieq_cstr(nm, table[j].name)) {
                rgDispId[i] = table[j].dispid;
                found = true;
                break;
            }
        }
        if (!found) hr = DISP_E_UNKNOWNNAME;
    }
    return hr;
}

static HRESULT std_get_type_info_count(UINT *pctinfo)
{
    if (!pctinfo || !tt_mem_writable(pctinfo, sizeof(UINT))) return E_POINTER;
    *pctinfo = 0;
    return S_OK;
}

static HRESULT std_get_type_info(ITypeInfo **ppti)
{
    if (ppti && tt_mem_writable(ppti, sizeof(void *))) *ppti = nullptr;
    return E_NOTIMPL;
}

/* ================================================================== 1. scrrun (10 classes) */

struct IFolder_;
struct IDrive_;
struct IFile_;
struct IFileCollection_;
struct IFolderCollection_;
struct IDriveCollection_;
struct ITextStream_;

struct IDictionary_ : IDispatch {
    virtual HRESULT WINAPI putref_Item(VARIANT *Key, VARIANT *pRetItem) = 0;
    virtual HRESULT WINAPI put_Item(VARIANT *Key, VARIANT *pRetItem) = 0;
    virtual HRESULT WINAPI get_Item(VARIANT *Key, VARIANT *pRetItem) = 0;
    virtual HRESULT WINAPI Add(VARIANT *Key, VARIANT *Item) = 0;
    virtual HRESULT WINAPI get_Count(LONG *pCount) = 0;
    virtual HRESULT WINAPI Exists(VARIANT *Key, VARIANT_BOOL *pExists) = 0;
    virtual HRESULT WINAPI Items(VARIANT *pItemsArray) = 0;
    virtual HRESULT WINAPI put_Key(VARIANT *Key, VARIANT *rhs) = 0;
    virtual HRESULT WINAPI Keys(VARIANT *pKeysArray) = 0;
    virtual HRESULT WINAPI Remove(VARIANT *Key) = 0;
    virtual HRESULT WINAPI RemoveAll() = 0;
    virtual HRESULT WINAPI put_CompareMode(LONG pcomp) = 0;
    virtual HRESULT WINAPI get_CompareMode(LONG *pcomp) = 0;
    virtual HRESULT WINAPI _NewEnum(IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI get_HashVal(VARIANT *Key, VARIANT *HashVal) = 0;
};

struct ITextStream_ : IDispatch {
    virtual HRESULT WINAPI get_Line(LONG *Line) = 0;
    virtual HRESULT WINAPI get_Column(LONG *Column) = 0;
    virtual HRESULT WINAPI get_AtEndOfStream(VARIANT_BOOL *EOS) = 0;
    virtual HRESULT WINAPI get_AtEndOfLine(VARIANT_BOOL *EOL) = 0;
    virtual HRESULT WINAPI Read(LONG Characters, BSTR *Text) = 0;
    virtual HRESULT WINAPI ReadLine(BSTR *Text) = 0;
    virtual HRESULT WINAPI ReadAll(BSTR *Text) = 0;
    virtual HRESULT WINAPI Write(BSTR Text) = 0;
    virtual HRESULT WINAPI WriteLine(BSTR Text) = 0;
    virtual HRESULT WINAPI WriteBlankLines(LONG Lines) = 0;
    virtual HRESULT WINAPI Skip(LONG Characters) = 0;
    virtual HRESULT WINAPI SkipLine() = 0;
    virtual HRESULT WINAPI Close() = 0;
};

struct IDrive_ : IDispatch {
    virtual HRESULT WINAPI get_Path(BSTR *pbstrPath) = 0;
    virtual HRESULT WINAPI get_DriveLetter(BSTR *pbstrLetter) = 0;
    virtual HRESULT WINAPI get_ShareName(BSTR *pbstrShareName) = 0;
    virtual HRESULT WINAPI get_DriveType(LONG *pdt) = 0;
    virtual HRESULT WINAPI get_RootFolder(IFolder_ **ppfolder) = 0;
    virtual HRESULT WINAPI get_AvailableSpace(VARIANT *pvarAvail) = 0;
    virtual HRESULT WINAPI get_FreeSpace(VARIANT *pvarFree) = 0;
    virtual HRESULT WINAPI get_TotalSize(VARIANT *pvarTotal) = 0;
    virtual HRESULT WINAPI get_VolumeName(BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI put_VolumeName(BSTR pbstrName) = 0;
    virtual HRESULT WINAPI get_FileSystem(BSTR *pbstrFileSystem) = 0;
    virtual HRESULT WINAPI get_SerialNumber(LONG *pulSerialNumber) = 0;
    virtual HRESULT WINAPI get_IsReady(VARIANT_BOOL *pfReady) = 0;
};

struct IDriveCollection_ : IDispatch {
    virtual HRESULT WINAPI get_Item(VARIANT Key, IDrive_ **ppdrive) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **ppenum) = 0;
    virtual HRESULT WINAPI get_Count(LONG *plCount) = 0;
};

struct IFile_ : IDispatch {
    virtual HRESULT WINAPI get_Path(BSTR *pbstrPath) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI put_Name(BSTR pbstrName) = 0;
    virtual HRESULT WINAPI get_ShortPath(BSTR *pbstrPath) = 0;
    virtual HRESULT WINAPI get_ShortName(BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI get_Drive(IDrive_ **ppdrive) = 0;
    virtual HRESULT WINAPI get_ParentFolder(IFolder_ **ppfolder) = 0;
    virtual HRESULT WINAPI get_Attributes(LONG *pfa) = 0;
    virtual HRESULT WINAPI put_Attributes(LONG pfa) = 0;
    virtual HRESULT WINAPI get_DateCreated(DATE *pdate) = 0;
    virtual HRESULT WINAPI get_DateLastModified(DATE *pdate) = 0;
    virtual HRESULT WINAPI get_DateLastAccessed(DATE *pdate) = 0;
    virtual HRESULT WINAPI get_Size(VARIANT *pvarSize) = 0;
    virtual HRESULT WINAPI get_Type(BSTR *pbstrType) = 0;
    virtual HRESULT WINAPI Delete(VARIANT_BOOL Force) = 0;
    virtual HRESULT WINAPI Copy(BSTR Destination, VARIANT_BOOL OverWriteFiles) = 0;
    virtual HRESULT WINAPI Move(BSTR Destination) = 0;
    virtual HRESULT WINAPI OpenAsTextStream(LONG IOMode, LONG Format, ITextStream_ **ppts) = 0;
};

struct IFileCollection_ : IDispatch {
    virtual HRESULT WINAPI get_Item(VARIANT Key, IFile_ **ppfile) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **ppenum) = 0;
    virtual HRESULT WINAPI get_Count(LONG *plCount) = 0;
};

struct IFolderCollection_ : IDispatch {
    virtual HRESULT WINAPI Add(BSTR Name, IFolder_ **ppfolder) = 0;
    virtual HRESULT WINAPI get_Item(VARIANT Key, IFolder_ **ppfolder) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **ppenum) = 0;
    virtual HRESULT WINAPI get_Count(LONG *plCount) = 0;
};

struct IFolder_ : IDispatch {
    virtual HRESULT WINAPI get_Path(BSTR *pbstrPath) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI put_Name(BSTR pbstrName) = 0;
    virtual HRESULT WINAPI get_ShortPath(BSTR *pbstrPath) = 0;
    virtual HRESULT WINAPI get_ShortName(BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI get_Drive(IDrive_ **ppdrive) = 0;
    virtual HRESULT WINAPI get_ParentFolder(IFolder_ **ppfolder) = 0;
    virtual HRESULT WINAPI get_Attributes(LONG *pfa) = 0;
    virtual HRESULT WINAPI put_Attributes(LONG pfa) = 0;
    virtual HRESULT WINAPI get_DateCreated(DATE *pdate) = 0;
    virtual HRESULT WINAPI get_DateLastModified(DATE *pdate) = 0;
    virtual HRESULT WINAPI get_DateLastAccessed(DATE *pdate) = 0;
    virtual HRESULT WINAPI get_Type(BSTR *pbstrType) = 0;
    virtual HRESULT WINAPI Delete(VARIANT_BOOL Force) = 0;
    virtual HRESULT WINAPI Copy(BSTR Destination, VARIANT_BOOL OverWriteFiles) = 0;
    virtual HRESULT WINAPI Move(BSTR Destination) = 0;
    virtual HRESULT WINAPI get_IsRootFolder(VARIANT_BOOL *pfRootFolder) = 0;
    virtual HRESULT WINAPI get_Size(VARIANT *pvarSize) = 0;
    virtual HRESULT WINAPI get_SubFolders(IFolderCollection_ **ppfolders) = 0;
    virtual HRESULT WINAPI get_Files(IFileCollection_ **ppfiles) = 0;
    virtual HRESULT WINAPI CreateTextFile(BSTR FileName, VARIANT_BOOL Overwrite, VARIANT_BOOL Unicode, ITextStream_ **ppts) = 0;
};

struct IFileSystem_ : IDispatch {
    virtual HRESULT WINAPI get_Drives(IDriveCollection_ **ppdrives) = 0;
    virtual HRESULT WINAPI BuildPath(BSTR Path, BSTR Name, BSTR *pbstrResult) = 0;
    virtual HRESULT WINAPI GetDriveName(BSTR Path, BSTR *pbstrResult) = 0;
    virtual HRESULT WINAPI GetParentFolderName(BSTR Path, BSTR *pbstrResult) = 0;
    virtual HRESULT WINAPI GetFileName(BSTR Path, BSTR *pbstrResult) = 0;
    virtual HRESULT WINAPI GetBaseName(BSTR Path, BSTR *pbstrResult) = 0;
    virtual HRESULT WINAPI GetExtensionName(BSTR Path, BSTR *pbstrResult) = 0;
    virtual HRESULT WINAPI GetAbsolutePathName(BSTR Path, BSTR *pbstrResult) = 0;
    virtual HRESULT WINAPI GetTempName(BSTR *pbstrResult) = 0;
    virtual HRESULT WINAPI DriveExists(BSTR DriveSpec, VARIANT_BOOL *pfExists) = 0;
    virtual HRESULT WINAPI FileExists(BSTR FileSpec, VARIANT_BOOL *pfExists) = 0;
    virtual HRESULT WINAPI FolderExists(BSTR FolderSpec, VARIANT_BOOL *pfExists) = 0;
    virtual HRESULT WINAPI GetDrive(BSTR DriveSpec, IDrive_ **ppdrive) = 0;
    virtual HRESULT WINAPI GetFile(BSTR FilePath, IFile_ **ppfile) = 0;
    virtual HRESULT WINAPI GetFolder(BSTR FolderPath, IFolder_ **ppfolder) = 0;
    virtual HRESULT WINAPI GetSpecialFolder(LONG SpecialFolder, IFolder_ **ppfolder) = 0;
    virtual HRESULT WINAPI DeleteFile(BSTR FileSpec, VARIANT_BOOL Force) = 0;
    virtual HRESULT WINAPI DeleteFolder(BSTR FolderSpec, VARIANT_BOOL Force) = 0;
    virtual HRESULT WINAPI MoveFile(BSTR Source, BSTR Destination) = 0;
    virtual HRESULT WINAPI MoveFolder(BSTR Source, BSTR Destination) = 0;
    virtual HRESULT WINAPI CopyFile(BSTR Source, BSTR Destination, VARIANT_BOOL OverWriteFiles) = 0;
    virtual HRESULT WINAPI CopyFolder(BSTR Source, BSTR Destination, VARIANT_BOOL OverWriteFiles) = 0;
    virtual HRESULT WINAPI CreateFolder(BSTR Path, IFolder_ **ppfolder) = 0;
    virtual HRESULT WINAPI CreateTextFile(BSTR FileName, VARIANT_BOOL Overwrite, VARIANT_BOOL Unicode, ITextStream_ **ppts) = 0;
    virtual HRESULT WINAPI OpenTextFile(BSTR FileName, LONG IOMode, VARIANT_BOOL Create, LONG Format, ITextStream_ **ppts) = 0;
};

struct IFileSystem3_ : IFileSystem_ {
    virtual HRESULT WINAPI GetStandardStream(LONG StandardStreamType, VARIANT_BOOL Unicode, ITextStream_ **ppts) = 0;
    virtual HRESULT WINAPI GetFileVersion(BSTR FileName, BSTR *FileVersion) = 0;
};

struct IScriptEncoder_ : IDispatch {
    virtual HRESULT WINAPI EncodeScriptFile(BSTR szExt, BSTR bstrStreamIn, LONG cFlags, BSTR bstrDefaultLang, BSTR *pbstrStreamOut) = 0;
};

/* --- Scripting.Dictionary --- */

struct DictKeyNorm {
    enum Kind { K_EMPTY, K_NUM, K_STR, K_PTR } kind = K_EMPTY;
    double num = 0.0;
    std::u16string str;
    uintptr_t ptr = 0;
};

static HRESULT normalize_dict_key(const VARIANT *k, DictKeyNorm *out)
{
    VARIANT v;
    HRESULT hr = unwrap_byref_readonly(k, &v);
    if (hr < 0) return hr;
    switch (v.vt) {
    case VT_EMPTY:
    case VT_NULL:
        out->kind = DictKeyNorm::K_EMPTY;
        return S_OK;
    case VT_BSTR:
        out->kind = DictKeyNorm::K_STR;
        return safe_read_wstr(v.bstrVal, &out->str, true) ? S_OK : E_INVALIDARG;
    case VT_I1: case VT_I2: case VT_I4: case VT_I8: case VT_INT:
    case VT_UI1: case VT_UI2: case VT_UI4: case VT_UI8: case VT_UINT:
    case VT_R4: case VT_R8: case VT_BOOL: case VT_DATE: {
        VARIANT d;
        tt_VariantInit(&d);
        hr = tt_VariantChangeType(&d, &v, 0, VT_R8);
        if (hr < 0) return hr;
        out->kind = DictKeyNorm::K_NUM;
        out->num = d.dblVal;
        return S_OK;
    }
    case VT_UNKNOWN:
    case VT_DISPATCH:
        if (v.punkVal && !probe_com_ptr(v.punkVal)) return E_INVALIDARG;
        out->kind = DictKeyNorm::K_PTR;
        out->ptr = (uintptr_t)v.punkVal;
        return S_OK;
    default:
        return E_INVALIDARG;
    }
}

static bool dict_keys_equal(const DictKeyNorm &a, const DictKeyNorm &b, LONG compare_mode)
{
    if (a.kind != b.kind) return false;
    switch (a.kind) {
    case DictKeyNorm::K_EMPTY: return true;
    case DictKeyNorm::K_NUM:   return a.num == b.num;
    case DictKeyNorm::K_PTR:   return a.ptr == b.ptr;
    case DictKeyNorm::K_STR:   return (compare_mode == 1) ? ascii_ieq(a.str, b.str) : (a.str == b.str);
    }
    return false;
}

static uint32_t dict_key_hash(const DictKeyNorm &k, LONG compare_mode)
{
    uint32_t h = 2166136261u;
    if (k.kind == DictKeyNorm::K_STR) {
        for (char16_t c : k.str) {
            if (compare_mode == 1 && c >= 'A' && c <= 'Z') c = (char16_t)(c + 32);
            h = (h ^ (uint32_t)c) * 16777619u;
        }
    } else if (k.kind == DictKeyNorm::K_NUM) {
        uint64_t bits = 0;
        memcpy(&bits, &k.num, sizeof bits);
        h = (uint32_t)(bits ^ (bits >> 32));
    } else if (k.kind == DictKeyNorm::K_PTR) {
        h = (uint32_t)(k.ptr ^ (k.ptr >> 16));
    }
    return h;
}

class DictionaryObj final : public IDictionary_ {
    struct Entry {
        DictKeyNorm norm;
        VarBox key;
        VarBox val;
    };
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    LONG compare_mode_ = 0; /* BinaryCompare */
    std::vector<Entry> entries_;
    ProvideClassInfoTearOff pci_{ static_cast<IDictionary_ *>(this), &CLSID_Dictionary_, "Dictionary" };

    ~DictionaryObj()
    {
        std::vector<Entry> trash;
        trash.swap(entries_);
        pthread_mutex_destroy(&mu_);
    }

    int find_locked(const DictKeyNorm &kn) const
    {
        for (size_t i = 0; i < entries_.size(); i++) {
            if (dict_keys_equal(entries_[i].norm, kn, compare_mode_)) return (int)i;
        }
        return -1;
    }

    static HRESULT copy_deref(VARIANT *dst, const VARIANT *src)
    {
        VARIANT v;
        HRESULT hr = unwrap_byref_readonly(src, &v);
        if (hr < 0) return hr;
        tt_VariantInit(dst);
        if (v.vt == VT_BSTR) {
            if (!v.bstrVal) {
                dst->vt = VT_BSTR;
                dst->bstrVal = nullptr;
                return S_OK;
            }
            std::u16string w;
            if (!safe_read_wstr(v.bstrVal, &w, true)) return E_INVALIDARG;
            BSTR copy = alloc_bstr(w);
            if (!copy) return E_OUTOFMEMORY;
            dst->vt = VT_BSTR;
            dst->bstrVal = copy;
            return S_OK;
        }
        if (v.vt == VT_UNKNOWN || v.vt == VT_DISPATCH) {
            if (v.punkVal && !probe_com_ptr(v.punkVal)) return E_INVALIDARG;
        } else if (v.vt & VT_ARRAY) {
            if (v.parray && !tt_mem_readable(v.parray, sizeof(SAFEARRAY))) return E_INVALIDARG;
        }
        return tt_VariantCopy(dst, &v);
    }

    static SAFEARRAY *make_varbox_safearray(const std::vector<VarBox> &boxes)
    {
        std::vector<VARIANT> raw;
        raw.reserve(boxes.size());
        for (const VarBox &b : boxes) raw.push_back(b->v);
        return make_variant_safearray(raw);
    }

public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IDictionary_) {
            AddRef();
            *out = static_cast<IDictionary_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Item", 0 }, { "Add", 1 }, { "Count", 2 }, { "Exists", 3 }, { "Items", 4 },
            { "Key", 5 }, { "Keys", 6 }, { "Remove", 7 }, { "RemoveAll", 8 },
            { "CompareMode", 9 }, { "HashVal", 10 }, { "_NewEnum", -4 },
        };
        return lookup_dispids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *p, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (!p || !tt_mem_readable(p, sizeof(DISPPARAMS))) return E_INVALIDARG;
        if (p->cArgs > 0) {
            size_t ab = 0;
            if (!p->rgvarg || !tt::checked_mul((size_t)p->cArgs, sizeof(VARIANT), &ab) || !tt_mem_readable(p->rgvarg, ab))
                return E_INVALIDARG;
        }
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        switch (id) {
        case 0: /* Item */
            if (flags & (DISPATCH_PROPERTYPUT_ | DISPATCH_PROPERTYPUTREF_)) {
                if (p->cArgs != 2) return DISP_E_BADPARAMCOUNT_;
                return put_Item(&p->rgvarg[1], &p->rgvarg[0]);
            }
            if (p->cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            if (!res) return S_OK;
            return get_Item(&p->rgvarg[0], res);
        case 1: /* Add */
            if (p->cArgs != 2) return DISP_E_BADPARAMCOUNT_;
            return Add(&p->rgvarg[1], &p->rgvarg[0]);
        case 2: /* Count */ {
            LONG c = 0;
            HRESULT hr = get_Count(&c);
            if (hr >= 0 && res) { tt_VariantInit(res); res->vt = VT_I4; res->lVal = c; }
            return hr;
        }
        case 3: /* Exists */ {
            if (p->cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            VARIANT_BOOL ex = VARIANT_FALSE;
            HRESULT hr = Exists(&p->rgvarg[0], &ex);
            if (hr >= 0 && res) { tt_VariantInit(res); res->vt = VT_BOOL; res->boolVal = ex; }
            return hr;
        }
        case 4: /* Items */
            return res ? Items(res) : S_OK;
        case 5: /* Key */
            if (p->cArgs != 2) return DISP_E_BADPARAMCOUNT_;
            return put_Key(&p->rgvarg[1], &p->rgvarg[0]);
        case 6: /* Keys */
            return res ? Keys(res) : S_OK;
        case 7: /* Remove */
            if (p->cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            return Remove(&p->rgvarg[0]);
        case 8: /* RemoveAll */
            return RemoveAll();
        case 9: /* CompareMode */
            if (flags & DISPATCH_PROPERTYPUT_) {
                if (p->cArgs != 1) return DISP_E_BADPARAMCOUNT_;
                LONG m = 0;
                HRESULT hr = variant_to_i4(&p->rgvarg[0], &m);
                return hr < 0 ? hr : put_CompareMode(m);
            }
            if (res) {
                LONG m = 0;
                HRESULT hr = get_CompareMode(&m);
                if (hr >= 0) { tt_VariantInit(res); res->vt = VT_I4; res->lVal = m; }
                return hr;
            }
            return S_OK;
        case 10: /* HashVal */
            if (p->cArgs != 1) return DISP_E_BADPARAMCOUNT_;
            return res ? get_HashVal(&p->rgvarg[0], res) : S_OK;
        case -4: /* _NewEnum */
            if (res) {
                IUnknown *en = nullptr;
                HRESULT hr = _NewEnum(&en);
                if (hr >= 0) { tt_VariantInit(res); res->vt = VT_UNKNOWN; res->punkVal = en; }
                return hr;
            }
            return S_OK;
        default:
            return DISP_E_MEMBERNOTFOUND;
        }
    }

    HRESULT WINAPI putref_Item(VARIANT *Key, VARIANT *pRetItem) override { return put_Item(Key, pRetItem); }
    HRESULT WINAPI put_Item(VARIANT *Key, VARIANT *pRetItem) override
    {
        DictKeyNorm kn;
        HRESULT hr = normalize_dict_key(Key, &kn);
        if (hr < 0) return hr;
        VARIANT kcopy, vcopy;
        hr = copy_deref(&kcopy, Key);
        if (hr < 0) return hr;
        VarBox kb = adopt_var(kcopy);
        hr = copy_deref(&vcopy, pRetItem);
        if (hr < 0) return hr;
        VarBox vb = adopt_var(vcopy);

        VarBox old_v;
        pthread_mutex_lock(&mu_);
        int idx = find_locked(kn);
        if (idx >= 0) {
            old_v.swap(entries_[(size_t)idx].val);
            entries_[(size_t)idx].val = std::move(vb);
        } else {
            entries_.push_back({ std::move(kn), std::move(kb), std::move(vb) });
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Item(VARIANT *Key, VARIANT *pRetItem) override
    {
        if (!pRetItem || !tt_mem_writable(pRetItem, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pRetItem);
        DictKeyNorm kn;
        HRESULT hr = normalize_dict_key(Key, &kn);
        if (hr < 0) return hr;

        VARIANT kcopy;
        hr = copy_deref(&kcopy, Key);
        if (hr < 0) return hr;
        VarBox kb = adopt_var(kcopy);
        VARIANT empty_v;
        tt_VariantInit(&empty_v);
        VarBox empty_vb = adopt_var(empty_v);

        VarBox found_vb;
        pthread_mutex_lock(&mu_);
        int idx = find_locked(kn);
        if (idx >= 0) {
            found_vb = entries_[(size_t)idx].val;
        } else {
            entries_.push_back({ std::move(kn), std::move(kb), std::move(empty_vb) });
        }
        pthread_mutex_unlock(&mu_);

        if (!found_vb) return S_OK; /* VT_EMPTY */
        return tt_VariantCopy(pRetItem, &found_vb->v);
    }
    HRESULT WINAPI Add(VARIANT *Key, VARIANT *Item) override
    {
        DictKeyNorm kn;
        HRESULT hr = normalize_dict_key(Key, &kn);
        if (hr < 0) return hr;
        VARIANT kcopy, vcopy;
        hr = copy_deref(&kcopy, Key);
        if (hr < 0) return hr;
        VarBox kb = adopt_var(kcopy);
        hr = copy_deref(&vcopy, Item);
        if (hr < 0) return hr;
        VarBox vb = adopt_var(vcopy);

        bool dup = false;
        pthread_mutex_lock(&mu_);
        if (find_locked(kn) >= 0) {
            dup = true;
        } else {
            entries_.push_back({ std::move(kn), std::move(kb), std::move(vb) });
        }
        pthread_mutex_unlock(&mu_);
        return dup ? CTL_E_KEY_ALREADY_EXISTS_ : S_OK;
    }
    HRESULT WINAPI get_Count(LONG *pCount) override
    {
        if (!pCount || !tt_mem_writable(pCount, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        *pCount = (LONG)entries_.size();
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Exists(VARIANT *Key, VARIANT_BOOL *pExists) override
    {
        if (!pExists || !tt_mem_writable(pExists, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pExists = VARIANT_FALSE;
        DictKeyNorm kn;
        HRESULT hr = normalize_dict_key(Key, &kn);
        if (hr < 0) return hr;
        pthread_mutex_lock(&mu_);
        *pExists = (find_locked(kn) >= 0) ? VARIANT_TRUE : VARIANT_FALSE;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Items(VARIANT *pItemsArray) override
    {
        if (!pItemsArray || !tt_mem_writable(pItemsArray, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pItemsArray);
        std::vector<VarBox> snap;
        pthread_mutex_lock(&mu_);
        snap.reserve(entries_.size());
        for (const Entry &e : entries_) snap.push_back(e.val);
        pthread_mutex_unlock(&mu_);

        SAFEARRAY *sa = make_varbox_safearray(snap);
        if (!sa) return E_OUTOFMEMORY;
        pItemsArray->vt = VT_ARRAY | VT_VARIANT;
        pItemsArray->parray = sa;
        return S_OK;
    }
    HRESULT WINAPI put_Key(VARIANT *Key, VARIANT *rhs) override
    {
        DictKeyNorm kn_old, kn_new;
        HRESULT hr = normalize_dict_key(Key, &kn_old);
        if (hr < 0) return hr;
        hr = normalize_dict_key(rhs, &kn_new);
        if (hr < 0) return hr;
        VARIANT new_kcopy;
        hr = copy_deref(&new_kcopy, rhs);
        if (hr < 0) return hr;
        VarBox new_kb = adopt_var(new_kcopy);

        VarBox old_kb;
        HRESULT res = S_OK;
        pthread_mutex_lock(&mu_);
        int idx = find_locked(kn_old);
        if (idx < 0) {
            res = CTL_E_ELEMENT_NOT_FOUND_;
        } else {
            int dup = find_locked(kn_new);
            if (dup >= 0 && dup != idx) {
                res = CTL_E_KEY_ALREADY_EXISTS_;
            } else {
                old_kb.swap(entries_[(size_t)idx].key);
                entries_[(size_t)idx].norm = std::move(kn_new);
                entries_[(size_t)idx].key = std::move(new_kb);
            }
        }
        pthread_mutex_unlock(&mu_);
        return res;
    }
    HRESULT WINAPI Keys(VARIANT *pKeysArray) override
    {
        if (!pKeysArray || !tt_mem_writable(pKeysArray, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pKeysArray);
        std::vector<VarBox> snap;
        pthread_mutex_lock(&mu_);
        snap.reserve(entries_.size());
        for (const Entry &e : entries_) snap.push_back(e.key);
        pthread_mutex_unlock(&mu_);

        SAFEARRAY *sa = make_varbox_safearray(snap);
        if (!sa) return E_OUTOFMEMORY;
        pKeysArray->vt = VT_ARRAY | VT_VARIANT;
        pKeysArray->parray = sa;
        return S_OK;
    }
    HRESULT WINAPI Remove(VARIANT *Key) override
    {
        DictKeyNorm kn;
        HRESULT hr = normalize_dict_key(Key, &kn);
        if (hr < 0) return hr;
        VarBox old_k, old_v;
        bool removed = false;
        pthread_mutex_lock(&mu_);
        int idx = find_locked(kn);
        if (idx >= 0) {
            old_k.swap(entries_[(size_t)idx].key);
            old_v.swap(entries_[(size_t)idx].val);
            entries_.erase(entries_.begin() + idx);
            removed = true;
        }
        pthread_mutex_unlock(&mu_);
        return removed ? S_OK : CTL_E_ELEMENT_NOT_FOUND_;
    }
    HRESULT WINAPI RemoveAll() override
    {
        std::vector<Entry> trash;
        pthread_mutex_lock(&mu_);
        trash.swap(entries_);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_CompareMode(LONG pcomp) override
    {
        if (pcomp < 0 || pcomp > 2) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (!entries_.empty()) {
            pthread_mutex_unlock(&mu_);
            return E_INVALIDARG;
        }
        compare_mode_ = pcomp;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_CompareMode(LONG *pcomp) override
    {
        if (!pcomp || !tt_mem_writable(pcomp, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        *pcomp = compare_mode_;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI _NewEnum(IUnknown **ppunk) override
    {
        if (!ppunk || !tt_mem_writable(ppunk, sizeof(void *))) return E_POINTER;
        *ppunk = nullptr;
        std::vector<VarBox> snap;
        pthread_mutex_lock(&mu_);
        snap.reserve(entries_.size());
        for (const Entry &e : entries_) snap.push_back(e.key);
        pthread_mutex_unlock(&mu_);
        std::vector<VARIANT> owned;
        owned.reserve(snap.size());
        for (const VarBox &b : snap) {
            VARIANT c;
            tt_VariantInit(&c);
            if (tt_VariantCopy(&c, &b->v) < 0) {
                for (VARIANT &x : owned) tt_VariantClear(&x);
                return E_OUTOFMEMORY;
            }
            owned.push_back(c);
        }
        VariantEnum *en = new (std::nothrow) VariantEnum(std::move(owned));
        if (!en) {
            for (VARIANT &x : owned) tt_VariantClear(&x);
            *ppunk = nullptr;
            return E_OUTOFMEMORY;
        }
        *ppunk = en;
        return S_OK;
    }
    HRESULT WINAPI get_HashVal(VARIANT *Key, VARIANT *HashVal) override
    {
        if (!HashVal || !tt_mem_writable(HashVal, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(HashVal);
        DictKeyNorm kn;
        HRESULT hr = normalize_dict_key(Key, &kn);
        if (hr < 0) return hr;
        pthread_mutex_lock(&mu_);
        LONG cm = compare_mode_;
        pthread_mutex_unlock(&mu_);
        HashVal->vt = VT_I4;
        HashVal->lVal = (LONG)dict_key_hash(kn, cm);
        return S_OK;
    }
};

/* --- Scripting.TextStream (file-backed) --- */

class FileTextStreamObj final : public ITextStream_ {
    LONG refs_ = 1;
    ProvideClassInfoTearOff pci_{ static_cast<ITextStream_ *>(this), &CLSID_TextStream_, "TextStream" };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    HANDLE h_ = (HANDLE)(LONG_PTR)-1;
    LONG mode_ = 1; /* 1=ForReading, 2=ForWriting, 8=ForAppending */
    bool unicode_ = false;
    bool owns_handle_ = true;
    bool closed_ = false;
    bool eof_ = false;
    LONG line_ = 1;
    LONG col_ = 1;
    std::vector<uint8_t> rbuf_;
    size_t rpos_ = 0;

    ~FileTextStreamObj()
    {
        Close();
        pthread_mutex_destroy(&mu_);
    }

    bool fill_locked()
    {
        if (rpos_ < rbuf_.size()) return true;
        if (closed_ || eof_ || h_ == (HANDLE)(LONG_PTR)-1 || !h_) return false;
        rbuf_.clear();
        rpos_ = 0;
        auto rf = lookup_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *)>("kernel32", "ReadFile");
        if (!rf) { eof_ = true; return false; }
        uint8_t tmp[4096];
        DWORD got = 0;
        if (!rf(h_, tmp, sizeof tmp, &got, nullptr) || got == 0) {
            eof_ = true;
            return false;
        }
        rbuf_.assign(tmp, tmp + got);
        return true;
    }

    int peek_char_locked()
    {
        if (!unicode_) {
            if (!fill_locked()) return -1;
            return rbuf_[rpos_];
        }
        if (rbuf_.size() - rpos_ < 2) {
            uint8_t carry = 0;
            bool has_carry = (rbuf_.size() - rpos_ == 1);
            if (has_carry) carry = rbuf_[rpos_];
            rbuf_.clear();
            rpos_ = 0;
            if (!fill_locked()) return -1;
            if (has_carry) rbuf_.insert(rbuf_.begin(), carry);
            if (rbuf_.size() < 2) { eof_ = true; return -1; }
        }
        return (int)((uint16_t)rbuf_[rpos_] | ((uint16_t)rbuf_[rpos_ + 1] << 8));
    }

    int next_char_locked()
    {
        int ch = peek_char_locked();
        if (ch < 0) return -1;
        rpos_ += unicode_ ? 2 : 1;
        if (ch == '\n') { line_++; col_ = 1; }
        else if (ch != '\r') { col_++; }
        return ch;
    }

    HRESULT write_u16_locked(const std::u16string &w)
    {
        if (closed_ || h_ == (HANDLE)(LONG_PTR)-1 || !h_) return E_FAIL;
        if (mode_ == 1) return CTL_E_BADFILEMODE_;
        if (w.empty()) return S_OK;
        auto wf = lookup_fn<BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *)>("kernel32", "WriteFile");
        if (!wf) return E_FAIL;

        std::string raw;
        const void *ptr = nullptr;
        size_t total = 0;
        if (unicode_) {
            ptr = w.data();
            total = w.size() * 2;
        } else {
            raw = u16_to_utf8(w);
            ptr = raw.data();
            total = raw.size();
        }
        const uint8_t *p = static_cast<const uint8_t *>(ptr);
        size_t off = 0;
        while (off < total) {
            DWORD chunk = (total - off > 0x100000) ? 0x100000 : (DWORD)(total - off);
            DWORD wr = 0;
            if (!wf(h_, p + off, chunk, &wr, nullptr) || wr == 0) return E_FAIL;
            off += wr;
        }
        for (char16_t c : w) {
            if (c == '\n') { line_++; col_ = 1; }
            else if (c != '\r') { col_++; }
        }
        return S_OK;
    }

public:
    FileTextStreamObj(HANDLE h, LONG mode, bool unicode, bool owns_handle = true)
        : h_(h), mode_(mode), unicode_(unicode), owns_handle_(owns_handle),
          closed_(h == (HANDLE)(LONG_PTR)-1 || !h) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_ITextStream_) {
            AddRef();
            *out = static_cast<ITextStream_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Line", 0x2710 }, { "Column", -529 }, { "AtEndOfStream", 0x2712 },
            { "AtEndOfLine", 0x2713 }, { "Read", 0x2714 }, { "ReadLine", 0x2715 },
            { "ReadAll", 0x2716 }, { "Write", 0x2717 }, { "WriteLine", 0x2718 },
            { "WriteBlankLines", 0x2719 }, { "Skip", 0x271a }, { "SkipLine", 0x271b },
            { "Close", 0x271c },
        };
        return lookup_dispids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override
    {
        return E_NOTIMPL;
    }

    HRESULT WINAPI get_Line(LONG *Line) override
    {
        if (!Line || !tt_mem_writable(Line, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        *Line = line_;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Column(LONG *Column) override
    {
        if (!Column || !tt_mem_writable(Column, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        *Column = col_;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_AtEndOfStream(VARIANT_BOOL *EOS) override
    {
        if (!EOS || !tt_mem_writable(EOS, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        if (closed_) { pthread_mutex_unlock(&mu_); return E_FAIL; }
        if (mode_ != 1) { pthread_mutex_unlock(&mu_); *EOS = VARIANT_TRUE; return CTL_E_BADFILEMODE_; }
        *EOS = (peek_char_locked() < 0) ? VARIANT_TRUE : VARIANT_FALSE;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_AtEndOfLine(VARIANT_BOOL *EOL) override
    {
        if (!EOL || !tt_mem_writable(EOL, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        if (closed_) { pthread_mutex_unlock(&mu_); return E_FAIL; }
        if (mode_ != 1) { pthread_mutex_unlock(&mu_); *EOL = VARIANT_TRUE; return CTL_E_BADFILEMODE_; }
        int c = peek_char_locked();
        *EOL = (c < 0 || c == '\r' || c == '\n') ? VARIANT_TRUE : VARIANT_FALSE;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Read(LONG Characters, BSTR *Text) override
    {
        if (!Text || !tt_mem_writable(Text, sizeof(BSTR))) return E_POINTER;
        *Text = nullptr;
        if (Characters < 0) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (closed_) { pthread_mutex_unlock(&mu_); return E_FAIL; }
        if (mode_ != 1) { pthread_mutex_unlock(&mu_); return CTL_E_BADFILEMODE_; }
        if (Characters == 0) {
            pthread_mutex_unlock(&mu_);
            *Text = tt_SysAllocStringLen(nullptr, 0);
            return S_OK;
        }
        if (unicode_) {
            std::u16string out;
            for (LONG i = 0; i < Characters; i++) {
                int c = next_char_locked();
                if (c < 0) break;
                out.push_back((char16_t)c);
            }
            pthread_mutex_unlock(&mu_);
            if (out.empty()) return CTL_E_ENDOFFILE_;
            *Text = alloc_bstr(out);
            return *Text ? S_OK : E_OUTOFMEMORY;
        } else {
            std::string out;
            for (LONG i = 0; i < Characters; i++) {
                int c = next_char_locked();
                if (c < 0) break;
                out.push_back((char)c);
            }
            pthread_mutex_unlock(&mu_);
            if (out.empty()) return CTL_E_ENDOFFILE_;
            *Text = alloc_bstr_utf8(out);
            return *Text ? S_OK : E_OUTOFMEMORY;
        }
    }
    HRESULT WINAPI ReadLine(BSTR *Text) override
    {
        if (!Text || !tt_mem_writable(Text, sizeof(BSTR))) return E_POINTER;
        *Text = nullptr;
        pthread_mutex_lock(&mu_);
        if (closed_) { pthread_mutex_unlock(&mu_); return E_FAIL; }
        if (mode_ != 1) { pthread_mutex_unlock(&mu_); return CTL_E_BADFILEMODE_; }
        if (peek_char_locked() < 0) { pthread_mutex_unlock(&mu_); return CTL_E_ENDOFFILE_; }
        if (unicode_) {
            std::u16string out;
            for (;;) {
                int c = next_char_locked();
                if (c < 0 || c == '\n') break;
                if (c == '\r' && peek_char_locked() == '\n') { next_char_locked(); break; }
                out.push_back((char16_t)c);
            }
            pthread_mutex_unlock(&mu_);
            *Text = alloc_bstr(out);
            return *Text ? S_OK : E_OUTOFMEMORY;
        } else {
            std::string out;
            for (;;) {
                int c = next_char_locked();
                if (c < 0 || c == '\n') break;
                if (c == '\r' && peek_char_locked() == '\n') { next_char_locked(); break; }
                out.push_back((char)c);
            }
            pthread_mutex_unlock(&mu_);
            *Text = alloc_bstr_utf8(out);
            return *Text ? S_OK : E_OUTOFMEMORY;
        }
    }
    HRESULT WINAPI ReadAll(BSTR *Text) override
    {
        if (!Text || !tt_mem_writable(Text, sizeof(BSTR))) return E_POINTER;
        *Text = nullptr;
        pthread_mutex_lock(&mu_);
        if (closed_) { pthread_mutex_unlock(&mu_); return E_FAIL; }
        if (mode_ != 1) { pthread_mutex_unlock(&mu_); return CTL_E_BADFILEMODE_; }
        if (unicode_) {
            std::u16string out;
            int c;
            while ((c = next_char_locked()) >= 0) out.push_back((char16_t)c);
            pthread_mutex_unlock(&mu_);
            *Text = alloc_bstr(out);
            return *Text ? S_OK : E_OUTOFMEMORY;
        } else {
            std::string out;
            int c;
            while ((c = next_char_locked()) >= 0) out.push_back((char)c);
            pthread_mutex_unlock(&mu_);
            *Text = alloc_bstr_utf8(out);
            return *Text ? S_OK : E_OUTOFMEMORY;
        }
    }
    HRESULT WINAPI Write(BSTR Text) override
    {
        std::u16string w;
        if (!safe_read_wstr(Text, &w, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        HRESULT hr = write_u16_locked(w);
        pthread_mutex_unlock(&mu_);
        return hr;
    }
    HRESULT WINAPI WriteLine(BSTR Text) override
    {
        std::u16string w;
        if (!safe_read_wstr(Text, &w, true)) return E_INVALIDARG;
        w.push_back('\r');
        w.push_back('\n');
        pthread_mutex_lock(&mu_);
        HRESULT hr = write_u16_locked(w);
        pthread_mutex_unlock(&mu_);
        return hr;
    }
    HRESULT WINAPI WriteBlankLines(LONG Lines) override
    {
        if (Lines < 0) return E_INVALIDARG;
        if (Lines > 65536) return E_OUTOFMEMORY;
        std::u16string w;
        w.reserve((size_t)Lines * 2);
        for (LONG i = 0; i < Lines; i++) { w.push_back('\r'); w.push_back('\n'); }
        pthread_mutex_lock(&mu_);
        HRESULT hr = write_u16_locked(w);
        pthread_mutex_unlock(&mu_);
        return hr;
    }
    HRESULT WINAPI Skip(LONG Characters) override
    {
        if (Characters < 0) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (closed_) { pthread_mutex_unlock(&mu_); return E_FAIL; }
        if (mode_ != 1) { pthread_mutex_unlock(&mu_); return CTL_E_BADFILEMODE_; }
        for (LONG i = 0; i < Characters; i++) {
            if (next_char_locked() < 0) break;
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SkipLine() override
    {
        pthread_mutex_lock(&mu_);
        if (closed_) { pthread_mutex_unlock(&mu_); return E_FAIL; }
        if (mode_ != 1) { pthread_mutex_unlock(&mu_); return CTL_E_BADFILEMODE_; }
        for (;;) {
            int c = next_char_locked();
            if (c < 0 || c == '\n') break;
            if (c == '\r' && peek_char_locked() == '\n') { next_char_locked(); break; }
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Close() override
    {
        pthread_mutex_lock(&mu_);
        HANDLE h = h_;
        bool owns = owns_handle_;
        h_ = (HANDLE)(LONG_PTR)-1;
        closed_ = true;
        rbuf_.clear();
        rpos_ = 0;
        pthread_mutex_unlock(&mu_);
        if (owns && h && h != (HANDLE)(LONG_PTR)-1) {
            auto ch = lookup_fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
            if (ch) ch(h);
        }
        return S_OK;
    }
};

/* --- Win32 path helpers for FileSystemObject / Drive / Folder / File --- */

static inline bool is_sep(char16_t c) { return c == '\\' || c == '/'; }

static std::u16string fso_strip_trailing_seps(const std::u16string &p)
{
    size_t n = p.size();
    while (n > 1 && is_sep(p[n - 1])) {
        if (n == 3 && p[1] == ':') break; /* keep "C:\" */
        n--;
    }
    return p.substr(0, n);
}

static std::u16string fso_get_drive_name(const std::u16string &p)
{
    if (p.size() >= 2 && p[1] == ':' && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')))
        return p.substr(0, 2);
    if (p.size() >= 2 && is_sep(p[0]) && is_sep(p[1])) {
        size_t s1 = 2;
        while (s1 < p.size() && !is_sep(p[s1])) s1++;
        if (s1 < p.size()) {
            size_t s2 = s1 + 1;
            while (s2 < p.size() && !is_sep(p[s2])) s2++;
            return p.substr(0, s2);
        }
    }
    return std::u16string();
}

static std::u16string fso_get_file_name(const std::u16string &p)
{
    size_t n = p.size();
    while (n > 0 && is_sep(p[n - 1])) n--;
    if (n == 0) return std::u16string();
    if (n == 2 && p[1] == ':') return std::u16string();
    size_t pos = n;
    while (pos > 0 && !is_sep(p[pos - 1]) && p[pos - 1] != ':') pos--;
    return p.substr(pos, n - pos);
}

static std::u16string fso_get_base_name(const std::u16string &p)
{
    std::u16string fn = fso_get_file_name(p);
    size_t dot = fn.rfind(u'.');
    if (dot != std::u16string::npos) return fn.substr(0, dot);
    return fn;
}

static std::u16string fso_get_ext_name(const std::u16string &p)
{
    std::u16string fn = fso_get_file_name(p);
    size_t dot = fn.rfind(u'.');
    if (dot != std::u16string::npos && dot + 1 < fn.size()) return fn.substr(dot + 1);
    return std::u16string();
}

static std::u16string fso_get_parent_folder(const std::u16string &p)
{
    size_t n = p.size();
    while (n > 0 && is_sep(p[n - 1])) n--;
    if (n == 0) return std::u16string();
    if (n == 2 && p[1] == ':') return std::u16string();
    size_t pos = n;
    while (pos > 0 && !is_sep(p[pos - 1])) pos--;
    if (pos == 0) return std::u16string();
    /* Keep root backslash for "C:\" or "\" */
    while (pos > 1 && is_sep(p[pos - 1])) {
        if (pos == 3 && p[1] == ':') break;
        pos--;
    }
    return p.substr(0, pos);
}

static std::u16string fso_build_path(const std::u16string &base, const std::u16string &name)
{
    if (base.empty()) return name;
    if (name.empty()) return base;
    std::u16string r = base;
    bool bsep = is_sep(r.back());
    bool nsep = is_sep(name.front());
    if (bsep && nsep) r.append(name.substr(1));
    else if (!bsep && !nsep) { r.push_back('\\'); r.append(name); }
    else r.append(name);
    return r;
}

static std::u16string fso_full_path(const std::u16string &p)
{
    if (p.empty()) return p;
    auto gfp = lookup_fn<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>("kernel32", "GetFullPathNameW");
    if (!gfp) return p;
    WCHAR buf[1024];
    DWORD n = gfp(reinterpret_cast<const WCHAR *>(p.c_str()), 1024, buf, nullptr);
    if (n > 0 && n < 1024) return std::u16string(reinterpret_cast<const char16_t *>(buf), n);
    return p;
}

static HRESULT open_text_stream_file(const std::u16string &path, LONG io_mode, bool create, LONG format, ITextStream_ **ppts)
{
    if (!ppts || !tt_mem_writable(ppts, sizeof(void *))) return E_POINTER;
    *ppts = nullptr;
    if (path.empty()) return E_INVALIDARG;
    if (io_mode != 1 && io_mode != 2 && io_mode != 8) return E_INVALIDARG;

    auto cf = lookup_fn<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("kernel32", "CreateFileW");
    auto sfp = lookup_fn<BOOL (WINAPI *)(HANDLE, int64_t, int64_t *, DWORD)>("kernel32", "SetFilePointerEx");
    auto rf = lookup_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *)>("kernel32", "ReadFile");
    auto wf = lookup_fn<BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *)>("kernel32", "WriteFile");
    auto ch = lookup_fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    if (!cf) return E_FAIL;

    DWORD access = (io_mode == 1) ? 0x80000000u /* GENERIC_READ */ : 0x40000000u /* GENERIC_WRITE */;
    DWORD share = 0x00000001u /* FILE_SHARE_READ */ | 0x00000002u /* FILE_SHARE_WRITE */;
    DWORD disp = 3; /* OPEN_EXISTING */
    if (io_mode == 2) disp = create ? 2 /* CREATE_ALWAYS */ : 5 /* TRUNCATE_EXISTING */;
    else if (io_mode == 8) disp = create ? 4 /* OPEN_ALWAYS */ : 3 /* OPEN_EXISTING */;
    else if (create) disp = 4 /* OPEN_ALWAYS */;

    HANDLE h = cf(reinterpret_cast<const WCHAR *>(path.c_str()), access, share, nullptr, disp, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (h == (HANDLE)(LONG_PTR)-1 || !h) return CTL_E_FILENOTFOUND_;

    bool unicode = (format == -1); /* TristateTrue */
    if (io_mode == 1 && rf) {
        uint8_t bom[2] = {};
        DWORD got = 0;
        if (rf(h, bom, 2, &got, nullptr) && got == 2 && bom[0] == 0xFF && bom[1] == 0xFE) {
            unicode = true;
        } else if (sfp) {
            int64_t zero = 0;
            sfp(h, 0, &zero, 0 /* FILE_BEGIN */);
        }
    } else if (io_mode == 8 && sfp) {
        int64_t pos = 0;
        sfp(h, 0, &pos, 2 /* FILE_END */);
        if (pos == 0 && unicode && wf) {
            uint8_t bom[2] = { 0xFF, 0xFE };
            DWORD wr = 0;
            wf(h, bom, 2, &wr, nullptr);
        }
    } else if (io_mode == 2 && unicode && wf) {
        uint8_t bom[2] = { 0xFF, 0xFE };
        DWORD wr = 0;
        if (!wf(h, bom, 2, &wr, nullptr)) {
            if (ch) ch(h);
            return E_FAIL;
        }
    }

    *ppts = new FileTextStreamObj(h, io_mode, unicode, true);
    return S_OK;
}

/* Forward factories for Drive/Folder/File/Collections */
static IDrive_ *make_drive(const std::u16string &root);
static IFolder_ *make_folder(const std::u16string &path);
static IFile_ *make_file(const std::u16string &path);
static IFolderCollection_ *make_folder_collection(const std::u16string &dir);
static IFileCollection_ *make_file_collection(const std::u16string &dir);
static IDriveCollection_ *make_drive_collection();
static bool fso_delete_file(const std::u16string &path, bool force);

struct WIN32_FIND_DATAW_ {
    DWORD dwFileAttributes;
    DWORD ftCreationLo, ftCreationHi;
    DWORD ftAccessLo, ftAccessHi;
    DWORD ftWriteLo, ftWriteHi;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD dwReserved0, dwReserved1;
    WCHAR cFileName[260];
    WCHAR cAlternateFileName[14];
};
static_assert(sizeof(WIN32_FIND_DATAW_) == 592);

static std::vector<std::u16string> list_dir_entries(const std::u16string &dir, bool want_dirs)
{
    std::vector<std::u16string> res;
    if (dir.empty()) return res;
    auto fff = lookup_fn<HANDLE (WINAPI *)(const WCHAR *, WIN32_FIND_DATAW_ *)>("kernel32", "FindFirstFileW");
    auto fnf = lookup_fn<BOOL (WINAPI *)(HANDLE, WIN32_FIND_DATAW_ *)>("kernel32", "FindNextFileW");
    auto fc  = lookup_fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "FindClose");
    if (!fff || !fnf || !fc) return res;
    std::u16string pat = fso_build_path(dir, u"*");
    WIN32_FIND_DATAW_ fd = {};
    HANDLE h = fff(reinterpret_cast<const WCHAR *>(pat.c_str()), &fd);
    if (h == (HANDLE)(LONG_PTR)-1 || !h) return res;
    do {
        std::u16string nm(reinterpret_cast<const char16_t *>(fd.cFileName));
        /* "." and "..", and host names Windows cannot have: as a Win32 path they are another file or this folder again */
        if (nm.empty() || nm.back() == u'.' || nm.back() == u' ' || nm.find(u'\\') != nm.npos) continue;
        bool is_dir = (fd.dwFileAttributes & 0x10u) != 0;
        if (is_dir == want_dirs) res.push_back(fso_build_path(dir, nm));
    } while (fnf(h, &fd));
    fc(h);
    return res;
}

class DriveObj final : public IDrive_ {
    LONG refs_ = 1;
    std::u16string root_; /* e.g. "C:\\" */
    ProvideClassInfoTearOff pci_{ static_cast<IDrive_ *>(this), &CLSID_Drive_, "Drive" };
    ~DriveObj() = default;
public:
    explicit DriveObj(std::u16string root) : root_(std::move(root)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IDrive_) {
            AddRef();
            *out = static_cast<IDrive_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Path", 0 }, { "DriveLetter", 0x2710 }, { "ShareName", 0x2711 },
            { "DriveType", 0x2712 }, { "RootFolder", 0x2713 }, { "FreeSpace", 0x2714 },
            { "AvailableSpace", 0x2715 }, { "TotalSize", 0x2716 }, { "VolumeName", 0x2717 },
            { "FileSystem", 0x2718 }, { "SerialNumber", 0x2719 }, { "IsReady", 0x271a },
        };
        return lookup_dispids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Path(BSTR *pbstrPath) override
    {
        if (!pbstrPath || !tt_mem_writable(pbstrPath, sizeof(BSTR))) return E_POINTER;
        std::u16string p = (root_.size() >= 2 && root_[1] == ':') ? root_.substr(0, 2) : root_;
        *pbstrPath = alloc_bstr(p);
        return *pbstrPath ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_DriveLetter(BSTR *pbstrLetter) override
    {
        if (!pbstrLetter || !tt_mem_writable(pbstrLetter, sizeof(BSTR))) return E_POINTER;
        std::u16string l = (!root_.empty()) ? root_.substr(0, 1) : std::u16string();
        *pbstrLetter = alloc_bstr(l);
        return *pbstrLetter ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_ShareName(BSTR *pbstrShareName) override
    {
        if (!pbstrShareName || !tt_mem_writable(pbstrShareName, sizeof(BSTR))) return E_POINTER;
        *pbstrShareName = tt_SysAllocStringLen(nullptr, 0);
        return S_OK;
    }
    HRESULT WINAPI get_DriveType(LONG *pdt) override
    {
        if (!pdt || !tt_mem_writable(pdt, sizeof(LONG))) return E_POINTER;
        auto gdt = lookup_fn<UINT (WINAPI *)(const WCHAR *)>("kernel32", "GetDriveTypeW");
        UINT t = (gdt && !root_.empty()) ? gdt(reinterpret_cast<const WCHAR *>(root_.c_str())) : 0;
        /* Win32 DRIVE_FIXED=3 -> DriveTypeConst Fixed=2 */
        switch (t) {
        case 2: *pdt = 1; break; /* Removable */
        case 3: *pdt = 2; break; /* Fixed */
        case 4: *pdt = 3; break; /* Remote */
        case 5: *pdt = 4; break; /* CDRom */
        case 6: *pdt = 5; break; /* RamDisk */
        default: *pdt = 0; break;
        }
        return S_OK;
    }
    HRESULT WINAPI get_RootFolder(IFolder_ **ppfolder) override
    {
        if (!ppfolder || !tt_mem_writable(ppfolder, sizeof(void *))) return E_POINTER;
        *ppfolder = make_folder(root_);
        return S_OK;
    }
    HRESULT WINAPI get_AvailableSpace(VARIANT *pvarAvail) override
    {
        if (!pvarAvail || !tt_mem_writable(pvarAvail, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pvarAvail);
        uint64_t avail = 0, total = 0, freeb = 0;
        auto gdf = lookup_fn<BOOL (WINAPI *)(const WCHAR *, uint64_t *, uint64_t *, uint64_t *)>("kernel32", "GetDiskFreeSpaceExW");
        if (gdf && !root_.empty()) gdf(reinterpret_cast<const WCHAR *>(root_.c_str()), &avail, &total, &freeb);
        pvarAvail->vt = VT_R8;
        pvarAvail->dblVal = (double)avail;
        return S_OK;
    }
    HRESULT WINAPI get_FreeSpace(VARIANT *pvarFree) override { return get_AvailableSpace(pvarFree); }
    HRESULT WINAPI get_TotalSize(VARIANT *pvarTotal) override
    {
        if (!pvarTotal || !tt_mem_writable(pvarTotal, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pvarTotal);
        uint64_t avail = 0, total = 0, freeb = 0;
        auto gdf = lookup_fn<BOOL (WINAPI *)(const WCHAR *, uint64_t *, uint64_t *, uint64_t *)>("kernel32", "GetDiskFreeSpaceExW");
        if (gdf && !root_.empty()) gdf(reinterpret_cast<const WCHAR *>(root_.c_str()), &avail, &total, &freeb);
        pvarTotal->vt = VT_R8;
        pvarTotal->dblVal = (double)total;
        return S_OK;
    }
    HRESULT WINAPI get_VolumeName(BSTR *pbstrName) override
    {
        if (!pbstrName || !tt_mem_writable(pbstrName, sizeof(BSTR))) return E_POINTER;
        WCHAR vol[260] = {};
        auto gvi = lookup_fn<BOOL (WINAPI *)(const WCHAR *, WCHAR *, DWORD, DWORD *, DWORD *, DWORD *, WCHAR *, DWORD)>("kernel32", "GetVolumeInformationW");
        if (gvi && !root_.empty()) gvi(reinterpret_cast<const WCHAR *>(root_.c_str()), vol, 260, nullptr, nullptr, nullptr, nullptr, 0);
        *pbstrName = tt_SysAllocString(vol);
        return S_OK;
    }
    HRESULT WINAPI put_VolumeName(BSTR) override { return E_NOTIMPL; }
    HRESULT WINAPI get_FileSystem(BSTR *pbstrFileSystem) override
    {
        if (!pbstrFileSystem || !tt_mem_writable(pbstrFileSystem, sizeof(BSTR))) return E_POINTER;
        WCHAR fs[64] = { 'N', 'T', 'F', 'S', 0 };
        auto gvi = lookup_fn<BOOL (WINAPI *)(const WCHAR *, WCHAR *, DWORD, DWORD *, DWORD *, DWORD *, WCHAR *, DWORD)>("kernel32", "GetVolumeInformationW");
        if (gvi && !root_.empty()) gvi(reinterpret_cast<const WCHAR *>(root_.c_str()), nullptr, 0, nullptr, nullptr, nullptr, fs, 64);
        *pbstrFileSystem = tt_SysAllocString(fs);
        return S_OK;
    }
    HRESULT WINAPI get_SerialNumber(LONG *pulSerialNumber) override
    {
        if (!pulSerialNumber || !tt_mem_writable(pulSerialNumber, sizeof(LONG))) return E_POINTER;
        DWORD ser = 0;
        auto gvi = lookup_fn<BOOL (WINAPI *)(const WCHAR *, WCHAR *, DWORD, DWORD *, DWORD *, DWORD *, WCHAR *, DWORD)>("kernel32", "GetVolumeInformationW");
        if (gvi && !root_.empty()) gvi(reinterpret_cast<const WCHAR *>(root_.c_str()), nullptr, 0, &ser, nullptr, nullptr, nullptr, 0);
        *pulSerialNumber = (LONG)ser;
        return S_OK;
    }
    HRESULT WINAPI get_IsReady(VARIANT_BOOL *pfReady) override
    {
        if (!pfReady || !tt_mem_writable(pfReady, sizeof(VARIANT_BOOL))) return E_POINTER;
        auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
        DWORD a = (gfa && !root_.empty()) ? gfa(reinterpret_cast<const WCHAR *>(root_.c_str())) : ~0u;
        *pfReady = (a != ~0u) ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
};

class DriveCollectionObj final : public IDriveCollection_ {
    LONG refs_ = 1;
    std::vector<std::u16string> drives_;
    ProvideClassInfoTearOff pci_{ static_cast<IDriveCollection_ *>(this), &CLSID_Drives_, "Drives" };
    ~DriveCollectionObj() = default;
public:
    DriveCollectionObj()
    {
        auto gld = lookup_fn<DWORD (WINAPI *)()>("kernel32", "GetLogicalDrives");
        DWORD mask = gld ? gld() : 4u;
        for (int i = 0; i < 26; i++) {
            if (mask & (1u << i)) {
                std::u16string d;
                d.push_back((char16_t)('A' + i));
                d.push_back(':');
                d.push_back('\\');
                drives_.push_back(std::move(d));
            }
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IDriveCollection_) {
            AddRef();
            *out = static_cast<IDriveCollection_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = { { "Item", 0 }, { "Count", 1 }, { "_NewEnum", -4 } };
        return lookup_dispids(kNames, 3, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_Item(VARIANT Key, IDrive_ **ppdrive) override
    {
        if (!ppdrive || !tt_mem_writable(ppdrive, sizeof(void *))) return E_POINTER;
        *ppdrive = nullptr;
        std::u16string s;
        if (variant_to_u16(&Key, &s) < 0 || s.empty()) return E_INVALIDARG;
        char16_t ch = s[0];
        if (ch >= 'a' && ch <= 'z') ch = (char16_t)(ch - 32);
        for (const auto &d : drives_) {
            if (!d.empty() && d[0] == ch) { *ppdrive = make_drive(d); return S_OK; }
        }
        return CTL_E_ELEMENT_NOT_FOUND_;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(void *))) return E_POINTER;
        std::vector<VARIANT> items;
        for (const auto &d : drives_) {
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = make_drive(d);
            items.push_back(v);
        }
        VariantEnum *en = new (std::nothrow) VariantEnum(std::move(items));
        if (!en) {
            for (VARIANT &x : items) tt_VariantClear(&x);
            *ppenum = nullptr;
            return E_OUTOFMEMORY;
        }
        *ppenum = en;
        return S_OK;
    }
    HRESULT WINAPI get_Count(LONG *plCount) override
    {
        if (!plCount || !tt_mem_writable(plCount, sizeof(LONG))) return E_POINTER;
        *plCount = (LONG)drives_.size();
        return S_OK;
    }
};

static bool is_valid_bare_name(const std::u16string &nn)
{
    if (nn.empty() || nn == u"." || nn == u"..") return false;
    for (char16_t c : nn) {
        if (c == u'\\' || c == u'/' || c == u':') return false;
    }
    return true;
}

class FileObj final : public IFile_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string path_;
    ProvideClassInfoTearOff pci_{ static_cast<IFile_ *>(this), &CLSID_File_, "File" };
    ~FileObj() { pthread_mutex_destroy(&mu_); }
    std::u16string snap_path()
    {
        pthread_mutex_lock(&mu_);
        std::u16string p = path_;
        pthread_mutex_unlock(&mu_);
        return p;
    }
public:
    explicit FileObj(std::u16string p) : path_(std::move(p)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IFile_) {
            AddRef();
            *out = static_cast<IFile_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Path", 0 }, { "Name", 0x3e8 }, { "ShortName", 0x3e9 }, { "ShortPath", 0x3ea },
            { "Attributes", 0x3eb }, { "Drive", 0x3ec }, { "ParentFolder", 0x3ed },
            { "Size", 0x3f1 }, { "Type", 0x3f2 }, { "Delete", 0x4b0 }, { "Copy", 0x4b2 },
            { "Move", 0x4b4 }, { "OpenAsTextStream", 0x44c },
        };
        return lookup_dispids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Path(BSTR *pbstrPath) override
    {
        if (!pbstrPath || !tt_mem_writable(pbstrPath, sizeof(BSTR))) return E_POINTER;
        *pbstrPath = alloc_bstr(snap_path());
        return *pbstrPath ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_Name(BSTR *pbstrName) override
    {
        if (!pbstrName || !tt_mem_writable(pbstrName, sizeof(BSTR))) return E_POINTER;
        *pbstrName = alloc_bstr(fso_get_file_name(snap_path()));
        return *pbstrName ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_Name(BSTR pbstrName) override
    {
        std::u16string nn;
        if (!safe_read_wstr(pbstrName, &nn, false) || !is_valid_bare_name(nn)) return E_INVALIDARG;
        std::u16string cur = snap_path();
        if (cur.empty()) return E_FAIL;
        std::u16string dst = fso_build_path(fso_get_parent_folder(cur), nn);
        auto mv = lookup_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("kernel32", "MoveFileExW");
        if (!mv || !mv(reinterpret_cast<const WCHAR *>(cur.c_str()), reinterpret_cast<const WCHAR *>(dst.c_str()), 0))
            return E_FAIL;
        pthread_mutex_lock(&mu_); path_ = std::move(dst); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_ShortPath(BSTR *pbstrPath) override { return get_Path(pbstrPath); }
    HRESULT WINAPI get_ShortName(BSTR *pbstrName) override { return get_Name(pbstrName); }
    HRESULT WINAPI get_Drive(IDrive_ **ppdrive) override
    {
        if (!ppdrive || !tt_mem_writable(ppdrive, sizeof(void *))) return E_POINTER;
        std::u16string drv = fso_get_drive_name(snap_path());
        if (drv.size() == 2 && drv[1] == ':') drv.push_back('\\');
        *ppdrive = make_drive(drv);
        return S_OK;
    }
    HRESULT WINAPI get_ParentFolder(IFolder_ **ppfolder) override
    {
        if (!ppfolder || !tt_mem_writable(ppfolder, sizeof(void *))) return E_POINTER;
        *ppfolder = make_folder(fso_get_parent_folder(snap_path()));
        return S_OK;
    }
    HRESULT WINAPI get_Attributes(LONG *pfa) override
    {
        if (!pfa || !tt_mem_writable(pfa, sizeof(LONG))) return E_POINTER;
        std::u16string cur = snap_path();
        auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
        DWORD a = (gfa && !cur.empty()) ? gfa(reinterpret_cast<const WCHAR *>(cur.c_str())) : ~0u;
        if (a == ~0u) return CTL_E_FILENOTFOUND_;
        *pfa = (LONG)(a & 0x0FFFu);
        return S_OK;
    }
    HRESULT WINAPI put_Attributes(LONG pfa) override
    {
        std::u16string cur = snap_path();
        auto sfa = lookup_fn<BOOL (WINAPI *)(const WCHAR *, DWORD)>("kernel32", "SetFileAttributesW");
        if (!sfa || cur.empty()) return E_FAIL;
        return sfa(reinterpret_cast<const WCHAR *>(cur.c_str()), (DWORD)pfa) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI get_DateCreated(DATE *pdate) override { if (!pdate || !tt_mem_writable(pdate, sizeof(DATE))) return E_POINTER; *pdate = 0.0; return S_OK; }
    HRESULT WINAPI get_DateLastModified(DATE *pdate) override { if (!pdate || !tt_mem_writable(pdate, sizeof(DATE))) return E_POINTER; *pdate = 0.0; return S_OK; }
    HRESULT WINAPI get_DateLastAccessed(DATE *pdate) override { if (!pdate || !tt_mem_writable(pdate, sizeof(DATE))) return E_POINTER; *pdate = 0.0; return S_OK; }
    HRESULT WINAPI get_Size(VARIANT *pvarSize) override
    {
        if (!pvarSize || !tt_mem_writable(pvarSize, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pvarSize);
        std::u16string cur = snap_path();
        auto fff = lookup_fn<HANDLE (WINAPI *)(const WCHAR *, WIN32_FIND_DATAW_ *)>("kernel32", "FindFirstFileW");
        auto fc  = lookup_fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "FindClose");
        if (!fff || !fc || cur.empty()) return CTL_E_FILENOTFOUND_;
        WIN32_FIND_DATAW_ fd = {};
        HANDLE h = fff(reinterpret_cast<const WCHAR *>(cur.c_str()), &fd);
        if (h == (HANDLE)(LONG_PTR)-1 || !h) return CTL_E_FILENOTFOUND_;
        fc(h);
        uint64_t sz = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        if (sz <= 0x7FFFFFFFu) { pvarSize->vt = VT_I4; pvarSize->lVal = (LONG)sz; }
        else { pvarSize->vt = VT_R8; pvarSize->dblVal = (double)sz; }
        return S_OK;
    }
    HRESULT WINAPI get_Type(BSTR *pbstrType) override
    {
        if (!pbstrType || !tt_mem_writable(pbstrType, sizeof(BSTR))) return E_POINTER;
        *pbstrType = alloc_bstr(u"File");
        return *pbstrType ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI Delete(VARIANT_BOOL Force) override
    {
        std::u16string cur = snap_path();
        if (cur.empty()) return CTL_E_FILENOTFOUND_;
        return fso_delete_file(cur, Force != VARIANT_FALSE) ? S_OK : CTL_E_FILENOTFOUND_;
    }
    HRESULT WINAPI Copy(BSTR Destination, VARIANT_BOOL OverWriteFiles) override
    {
        std::u16string dst;
        if (!safe_read_wstr(Destination, &dst, false) || dst.empty()) return E_INVALIDARG;
        std::u16string cur = snap_path();
        auto cp = lookup_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, BOOL)>("kernel32", "CopyFileW");
        if (!cp || cur.empty()) return E_FAIL;
        return cp(reinterpret_cast<const WCHAR *>(cur.c_str()), reinterpret_cast<const WCHAR *>(dst.c_str()),
                  OverWriteFiles == VARIANT_FALSE ? TRUE : FALSE) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI Move(BSTR Destination) override
    {
        std::u16string dst;
        if (!safe_read_wstr(Destination, &dst, false) || dst.empty()) return E_INVALIDARG;
        std::u16string cur = snap_path();
        auto mv = lookup_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("kernel32", "MoveFileExW");
        if (!mv || cur.empty()) return E_FAIL;
        if (!mv(reinterpret_cast<const WCHAR *>(cur.c_str()), reinterpret_cast<const WCHAR *>(dst.c_str()), 0))
            return E_FAIL;
        pthread_mutex_lock(&mu_); path_ = std::move(dst); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI OpenAsTextStream(LONG IOMode, LONG Format, ITextStream_ **ppts) override
    {
        return open_text_stream_file(snap_path(), IOMode, false, Format, ppts);
    }
};

class FileCollectionObj final : public IFileCollection_ {
    LONG refs_ = 1;
    std::u16string dir_;
    ProvideClassInfoTearOff pci_{ static_cast<IFileCollection_ *>(this), &CLSID_Files_, "Files" };
    ~FileCollectionObj() = default;
public:
    explicit FileCollectionObj(std::u16string dir) : dir_(std::move(dir)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IFileCollection_) {
            AddRef();
            *out = static_cast<IFileCollection_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = { { "Item", 0 }, { "Count", 1 }, { "_NewEnum", -4 } };
        return lookup_dispids(kNames, 3, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_Item(VARIANT Key, IFile_ **ppfile) override
    {
        if (!ppfile || !tt_mem_writable(ppfile, sizeof(void *))) return E_POINTER;
        *ppfile = nullptr;
        std::u16string nm;
        if (variant_to_u16(&Key, &nm) < 0 || nm.empty()) return E_INVALIDARG;
        std::u16string full = fso_build_path(dir_, nm);
        auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
        DWORD a = gfa ? gfa(reinterpret_cast<const WCHAR *>(full.c_str())) : ~0u;
        if (a == ~0u || (a & 0x10u)) return CTL_E_FILENOTFOUND_;
        *ppfile = make_file(full);
        return S_OK;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(void *))) return E_POINTER;
        std::vector<VARIANT> items;
        for (const auto &p : list_dir_entries(dir_, false)) {
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = make_file(p);
            items.push_back(v);
        }
        VariantEnum *en = new (std::nothrow) VariantEnum(std::move(items));
        if (!en) {
            for (VARIANT &x : items) tt_VariantClear(&x);
            *ppenum = nullptr;
            return E_OUTOFMEMORY;
        }
        *ppenum = en;
        return S_OK;
    }
    HRESULT WINAPI get_Count(LONG *plCount) override
    {
        if (!plCount || !tt_mem_writable(plCount, sizeof(LONG))) return E_POINTER;
        *plCount = (LONG)list_dir_entries(dir_, false).size();
        return S_OK;
    }
};

class FolderCollectionObj final : public IFolderCollection_ {
    LONG refs_ = 1;
    std::u16string dir_;
    ProvideClassInfoTearOff pci_{ static_cast<IFolderCollection_ *>(this), &CLSID_Folders_, "Folders" };
    ~FolderCollectionObj() = default;
public:
    explicit FolderCollectionObj(std::u16string dir) : dir_(std::move(dir)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IFolderCollection_) {
            AddRef();
            *out = static_cast<IFolderCollection_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = { { "Item", 0 }, { "Count", 1 }, { "Add", 2 }, { "_NewEnum", -4 } };
        return lookup_dispids(kNames, 4, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI Add(BSTR Name, IFolder_ **ppfolder) override
    {
        if (!ppfolder || !tt_mem_writable(ppfolder, sizeof(void *))) return E_POINTER;
        *ppfolder = nullptr;
        std::u16string nm;
        if (!safe_read_wstr(Name, &nm, false) || nm.empty()) return E_INVALIDARG;
        std::u16string full = fso_build_path(dir_, nm);
        auto cd = lookup_fn<BOOL (WINAPI *)(const WCHAR *, void *)>("kernel32", "CreateDirectoryW");
        if (!cd || !cd(reinterpret_cast<const WCHAR *>(full.c_str()), nullptr)) return CTL_E_FILEALREADYEXISTS_;
        *ppfolder = make_folder(full);
        return S_OK;
    }
    HRESULT WINAPI get_Item(VARIANT Key, IFolder_ **ppfolder) override
    {
        if (!ppfolder || !tt_mem_writable(ppfolder, sizeof(void *))) return E_POINTER;
        *ppfolder = nullptr;
        std::u16string nm;
        if (variant_to_u16(&Key, &nm) < 0 || nm.empty()) return E_INVALIDARG;
        std::u16string full = fso_build_path(dir_, nm);
        auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
        DWORD a = gfa ? gfa(reinterpret_cast<const WCHAR *>(full.c_str())) : ~0u;
        if (a == ~0u || !(a & 0x10u)) return CTL_E_PATHNOTFOUND_;
        *ppfolder = make_folder(full);
        return S_OK;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(void *))) return E_POINTER;
        std::vector<VARIANT> items;
        for (const auto &p : list_dir_entries(dir_, true)) {
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = make_folder(p);
            items.push_back(v);
        }
        VariantEnum *en = new (std::nothrow) VariantEnum(std::move(items));
        if (!en) {
            for (VARIANT &x : items) tt_VariantClear(&x);
            *ppenum = nullptr;
            return E_OUTOFMEMORY;
        }
        *ppenum = en;
        return S_OK;
    }
    HRESULT WINAPI get_Count(LONG *plCount) override
    {
        if (!plCount || !tt_mem_writable(plCount, sizeof(LONG))) return E_POINTER;
        *plCount = (LONG)list_dir_entries(dir_, true).size();
        return S_OK;
    }
};

static bool is_regular_unix_file(const std::u16string &path)
{
    tt::U8 u8(reinterpret_cast<const WCHAR *>(path.c_str()));
    char *u = u8.c_str() ? tt_win_to_unix(u8.c_str()) : nullptr;
    if (!u) return false;
    struct stat st;
    bool reg = !lstat(u, &st) && S_ISREG(st.st_mode);
    free(u);
    return reg;
}

/* Try DeleteFileW first so file symlinks unlink directly without mutating the target's read-only bit (rev-590 L2/L5, rev-601 L2-R) */
static bool fso_delete_file(const std::u16string &path, bool force)
{
    auto df = lookup_fn<BOOL (WINAPI *)(const WCHAR *)>("kernel32", "DeleteFileW");
    if (!df || path.empty()) return false;
    if (df(reinterpret_cast<const WCHAR *>(path.c_str()))) return true;
    if (!force) return false;
    auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
    auto sfa = lookup_fn<BOOL (WINAPI *)(const WCHAR *, DWORD)>("kernel32", "SetFileAttributesW");
    if (!gfa || !sfa) return false;
    DWORD a = gfa(reinterpret_cast<const WCHAR *>(path.c_str()));
    if (a == ~0u || !(a & 0x01u) || (a & 0x10u) || (a & 0x400u) || !is_regular_unix_file(path)) return false;
    sfa(reinterpret_cast<const WCHAR *>(path.c_str()), a & ~0x01u);
    if (df(reinterpret_cast<const WCHAR *>(path.c_str()))) return true;
    sfa(reinterpret_cast<const WCHAR *>(path.c_str()), a);
    return false;
}

/* dir: a full path. A link goes, never what it leads to; the first failure ends it, as on Windows */
static bool delete_folder_recursive(const std::u16string &dir, bool force = false, int depth = 0)
{
    if (depth > 32 || dir.size() <= 3 ||
        ((dir.size() == 6 || (dir.size() == 7 && is_sep(dir[6]))) &&
         (!dir.compare(0, 4, u"\\\\?\\") || !dir.compare(0, 4, u"\\\\.\\")) && dir[5] == ':'))
        return false;
    auto rd = lookup_fn<BOOL (WINAPI *)(const WCHAR *)>("kernel32", "RemoveDirectoryW");
    auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
    if (!rd || !gfa) return false;
    DWORD a = gfa(reinterpret_cast<const WCHAR *>(dir.c_str()));
    if (a == ~0u || !(a & 0x10u)) return false;
    if (!(a & 0x400u)) {
        if (tt_host_protected(reinterpret_cast<const WCHAR *>(dir.c_str()))) return false;
        for (const auto &f : list_dir_entries(dir, false))
            if (!fso_delete_file(f, force)) return false;
        for (const auto &sub : list_dir_entries(dir, true))
            if (!delete_folder_recursive(sub, force, depth + 1)) return false;
        if (force && (a & 0x01u)) {
            if (auto sfa = lookup_fn<BOOL (WINAPI *)(const WCHAR *, DWORD)>("kernel32", "SetFileAttributesW"))
                sfa(reinterpret_cast<const WCHAR *>(dir.c_str()), a & ~0x01u);
        }
    }
    if (rd(reinterpret_cast<const WCHAR *>(dir.c_str())) != FALSE) return true;
    if (force && !(a & 0x400u) && (a & 0x01u)) {
        if (auto sfa = lookup_fn<BOOL (WINAPI *)(const WCHAR *, DWORD)>("kernel32", "SetFileAttributesW"))
            sfa(reinterpret_cast<const WCHAR *>(dir.c_str()), a);
    }
    return false;
}

class FolderObj final : public IFolder_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string path_;
    ProvideClassInfoTearOff pci_{ static_cast<IFolder_ *>(this), &CLSID_Folder_, "Folder" };
    ~FolderObj() { pthread_mutex_destroy(&mu_); }
    std::u16string snap_path()
    {
        pthread_mutex_lock(&mu_);
        std::u16string p = path_;
        pthread_mutex_unlock(&mu_);
        return p;
    }
public:
    explicit FolderObj(std::u16string p) : path_(fso_strip_trailing_seps(p)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IFolder_) {
            AddRef();
            *out = static_cast<IFolder_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Path", 0 }, { "Name", 0x3e8 }, { "ShortName", 0x3e9 }, { "ShortPath", 0x3ea },
            { "Attributes", 0x3eb }, { "Drive", 0x3ec }, { "ParentFolder", 0x3ed },
            { "Size", 0x3f1 }, { "Type", 0x3f2 }, { "Delete", 0x4b1 }, { "Copy", 0x4b3 },
            { "Move", 0x4b5 }, { "IsRootFolder", 0x2710 }, { "SubFolders", 0x2711 },
            { "Files", 0x2712 }, { "CreateTextFile", 0x44d },
        };
        return lookup_dispids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Path(BSTR *pbstrPath) override
    {
        if (!pbstrPath || !tt_mem_writable(pbstrPath, sizeof(BSTR))) return E_POINTER;
        *pbstrPath = alloc_bstr(snap_path());
        return *pbstrPath ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_Name(BSTR *pbstrName) override
    {
        if (!pbstrName || !tt_mem_writable(pbstrName, sizeof(BSTR))) return E_POINTER;
        *pbstrName = alloc_bstr(fso_get_file_name(snap_path()));
        return *pbstrName ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_Name(BSTR pbstrName) override
    {
        std::u16string nn;
        if (!safe_read_wstr(pbstrName, &nn, false) || !is_valid_bare_name(nn)) return E_INVALIDARG;
        std::u16string cur = snap_path();
        if (cur.empty()) return E_FAIL;
        std::u16string dst = fso_build_path(fso_get_parent_folder(cur), nn);
        auto mv = lookup_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("kernel32", "MoveFileExW");
        if (!mv || !mv(reinterpret_cast<const WCHAR *>(cur.c_str()), reinterpret_cast<const WCHAR *>(dst.c_str()), 0))
            return E_FAIL;
        pthread_mutex_lock(&mu_); path_ = std::move(dst); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_ShortPath(BSTR *pbstrPath) override { return get_Path(pbstrPath); }
    HRESULT WINAPI get_ShortName(BSTR *pbstrName) override { return get_Name(pbstrName); }
    HRESULT WINAPI get_Drive(IDrive_ **ppdrive) override
    {
        if (!ppdrive || !tt_mem_writable(ppdrive, sizeof(void *))) return E_POINTER;
        std::u16string drv = fso_get_drive_name(snap_path());
        if (drv.size() == 2 && drv[1] == ':') drv.push_back('\\');
        *ppdrive = make_drive(drv);
        return S_OK;
    }
    HRESULT WINAPI get_ParentFolder(IFolder_ **ppfolder) override
    {
        if (!ppfolder || !tt_mem_writable(ppfolder, sizeof(void *))) return E_POINTER;
        *ppfolder = make_folder(fso_get_parent_folder(snap_path()));
        return S_OK;
    }
    HRESULT WINAPI get_Attributes(LONG *pfa) override
    {
        if (!pfa || !tt_mem_writable(pfa, sizeof(LONG))) return E_POINTER;
        std::u16string cur = snap_path();
        auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
        DWORD a = (gfa && !cur.empty()) ? gfa(reinterpret_cast<const WCHAR *>(cur.c_str())) : ~0u;
        if (a == ~0u) return CTL_E_PATHNOTFOUND_;
        *pfa = (LONG)(a & 0x0FFFu);
        return S_OK;
    }
    HRESULT WINAPI put_Attributes(LONG pfa) override
    {
        std::u16string cur = snap_path();
        auto sfa = lookup_fn<BOOL (WINAPI *)(const WCHAR *, DWORD)>("kernel32", "SetFileAttributesW");
        if (!sfa || cur.empty()) return E_FAIL;
        return sfa(reinterpret_cast<const WCHAR *>(cur.c_str()), (DWORD)pfa) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI get_DateCreated(DATE *pdate) override { if (!pdate || !tt_mem_writable(pdate, sizeof(DATE))) return E_POINTER; *pdate = 0.0; return S_OK; }
    HRESULT WINAPI get_DateLastModified(DATE *pdate) override { if (!pdate || !tt_mem_writable(pdate, sizeof(DATE))) return E_POINTER; *pdate = 0.0; return S_OK; }
    HRESULT WINAPI get_DateLastAccessed(DATE *pdate) override { if (!pdate || !tt_mem_writable(pdate, sizeof(DATE))) return E_POINTER; *pdate = 0.0; return S_OK; }
    HRESULT WINAPI get_Type(BSTR *pbstrType) override
    {
        if (!pbstrType || !tt_mem_writable(pbstrType, sizeof(BSTR))) return E_POINTER;
        *pbstrType = alloc_bstr(u"File Folder");
        return *pbstrType ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI Delete(VARIANT_BOOL Force) override { return delete_folder_recursive(fso_full_path(snap_path()), Force != VARIANT_FALSE) ? S_OK : CTL_E_PATHNOTFOUND_; }
    HRESULT WINAPI Copy(BSTR, VARIANT_BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI Move(BSTR Destination) override
    {
        std::u16string dst;
        if (!safe_read_wstr(Destination, &dst, false) || dst.empty()) return E_INVALIDARG;
        std::u16string cur = snap_path();
        auto mv = lookup_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("kernel32", "MoveFileExW");
        if (!mv || cur.empty() || !mv(reinterpret_cast<const WCHAR *>(cur.c_str()), reinterpret_cast<const WCHAR *>(dst.c_str()), 0))
            return E_FAIL;
        pthread_mutex_lock(&mu_); path_ = std::move(dst); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_IsRootFolder(VARIANT_BOOL *pfRootFolder) override
    {
        if (!pfRootFolder || !tt_mem_writable(pfRootFolder, sizeof(VARIANT_BOOL))) return E_POINTER;
        std::u16string cur = snap_path();
        bool is_root = (cur.size() == 3 && cur[1] == ':' && is_sep(cur[2])) ||
                       (cur.size() == 1 && is_sep(cur[0]));
        *pfRootFolder = is_root ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    HRESULT WINAPI get_Size(VARIANT *pvarSize) override
    {
        if (!pvarSize || !tt_mem_writable(pvarSize, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pvarSize);
        pvarSize->vt = VT_I4;
        pvarSize->lVal = 0;
        return S_OK;
    }
    HRESULT WINAPI get_SubFolders(IFolderCollection_ **ppfolders) override
    {
        if (!ppfolders || !tt_mem_writable(ppfolders, sizeof(void *))) return E_POINTER;
        *ppfolders = make_folder_collection(snap_path());
        return S_OK;
    }
    HRESULT WINAPI get_Files(IFileCollection_ **ppfiles) override
    {
        if (!ppfiles || !tt_mem_writable(ppfiles, sizeof(void *))) return E_POINTER;
        *ppfiles = make_file_collection(snap_path());
        return S_OK;
    }
    HRESULT WINAPI CreateTextFile(BSTR FileName, VARIANT_BOOL Overwrite, VARIANT_BOOL Unicode, ITextStream_ **ppts) override
    {
        std::u16string fn;
        if (!safe_read_wstr(FileName, &fn, false) || fn.empty()) return E_INVALIDARG;
        std::u16string full = fso_build_path(snap_path(), fn);
        if (Overwrite == VARIANT_FALSE) {
            auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
            if (gfa && gfa(reinterpret_cast<const WCHAR *>(full.c_str())) != ~0u) return CTL_E_FILEALREADYEXISTS_;
        }
        return open_text_stream_file(full, 2 /* ForWriting */, true, Unicode ? -1 : 0, ppts);
    }
};

static IDrive_ *make_drive(const std::u16string &root) { return new DriveObj(root); }
static IFolder_ *make_folder(const std::u16string &path) { return new FolderObj(path); }
static IFile_ *make_file(const std::u16string &path) { return new FileObj(path); }
static IFolderCollection_ *make_folder_collection(const std::u16string &dir) { return new FolderCollectionObj(dir); }
static IFileCollection_ *make_file_collection(const std::u16string &dir) { return new FileCollectionObj(dir); }
static IDriveCollection_ *make_drive_collection() { return new DriveCollectionObj(); }

/* --- Scripting.FileSystemObject --- */

class FileSystemObjectObj final : public IFileSystem3_ {
    LONG refs_ = 1;
    ProvideClassInfoTearOff pci_{ static_cast<IFileSystem3_ *>(this), &CLSID_FileSystemObject_, "FileSystemObject" };
    ~FileSystemObjectObj() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IFileSystem_ || *riid == IID_IFileSystem3_) {
            AddRef();
            *out = static_cast<IFileSystem3_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Drives", 0x271a }, { "BuildPath", 0x2710 }, { "GetAbsolutePathName", 0x2712 },
            { "GetTempName", 0x2713 }, { "GetDriveName", 0x2714 }, { "GetParentFolderName", 0x2715 },
            { "GetFileName", 0x2716 }, { "GetBaseName", 0x2717 }, { "GetExtensionName", 0x2718 },
            { "GetDrive", 0x271b }, { "GetFile", 0x271c }, { "GetFolder", 0x271d },
            { "GetSpecialFolder", 0x271e }, { "DriveExists", 0x271f }, { "FileExists", 0x2720 },
            { "FolderExists", 0x2721 }, { "DeleteFile", 0x4b0 }, { "DeleteFolder", 0x4b1 },
            { "CopyFile", 0x4b2 }, { "CopyFolder", 0x4b3 }, { "MoveFile", 0x4b4 },
            { "MoveFolder", 0x4b5 }, { "CreateFolder", 0x460 }, { "CreateTextFile", 0x44d },
            { "OpenTextFile", 0x44c }, { "GetStandardStream", 0x4e20 }, { "GetFileVersion", 0x4e2a },
        };
        return lookup_dispids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Drives(IDriveCollection_ **ppdrives) override
    {
        if (!ppdrives || !tt_mem_writable(ppdrives, sizeof(void *))) return E_POINTER;
        *ppdrives = make_drive_collection();
        return S_OK;
    }
    HRESULT WINAPI BuildPath(BSTR Path, BSTR Name, BSTR *pbstrResult) override
    {
        if (!pbstrResult || !tt_mem_writable(pbstrResult, sizeof(BSTR))) return E_POINTER;
        *pbstrResult = nullptr;
        std::u16string p, n;
        if (!safe_read_wstr(Path, &p, true) || !safe_read_wstr(Name, &n, true)) return E_INVALIDARG;
        *pbstrResult = alloc_bstr(fso_build_path(p, n));
        return *pbstrResult ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetDriveName(BSTR Path, BSTR *pbstrResult) override
    {
        if (!pbstrResult || !tt_mem_writable(pbstrResult, sizeof(BSTR))) return E_POINTER;
        *pbstrResult = nullptr;
        std::u16string p;
        if (!safe_read_wstr(Path, &p, true)) return E_INVALIDARG;
        *pbstrResult = alloc_bstr(fso_get_drive_name(p));
        return *pbstrResult ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetParentFolderName(BSTR Path, BSTR *pbstrResult) override
    {
        if (!pbstrResult || !tt_mem_writable(pbstrResult, sizeof(BSTR))) return E_POINTER;
        *pbstrResult = nullptr;
        std::u16string p;
        if (!safe_read_wstr(Path, &p, true)) return E_INVALIDARG;
        *pbstrResult = alloc_bstr(fso_get_parent_folder(p));
        return *pbstrResult ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetFileName(BSTR Path, BSTR *pbstrResult) override
    {
        if (!pbstrResult || !tt_mem_writable(pbstrResult, sizeof(BSTR))) return E_POINTER;
        *pbstrResult = nullptr;
        std::u16string p;
        if (!safe_read_wstr(Path, &p, true)) return E_INVALIDARG;
        *pbstrResult = alloc_bstr(fso_get_file_name(p));
        return *pbstrResult ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetBaseName(BSTR Path, BSTR *pbstrResult) override
    {
        if (!pbstrResult || !tt_mem_writable(pbstrResult, sizeof(BSTR))) return E_POINTER;
        *pbstrResult = nullptr;
        std::u16string p;
        if (!safe_read_wstr(Path, &p, true)) return E_INVALIDARG;
        *pbstrResult = alloc_bstr(fso_get_base_name(p));
        return *pbstrResult ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetExtensionName(BSTR Path, BSTR *pbstrResult) override
    {
        if (!pbstrResult || !tt_mem_writable(pbstrResult, sizeof(BSTR))) return E_POINTER;
        *pbstrResult = nullptr;
        std::u16string p;
        if (!safe_read_wstr(Path, &p, true)) return E_INVALIDARG;
        *pbstrResult = alloc_bstr(fso_get_ext_name(p));
        return *pbstrResult ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetAbsolutePathName(BSTR Path, BSTR *pbstrResult) override
    {
        if (!pbstrResult || !tt_mem_writable(pbstrResult, sizeof(BSTR))) return E_POINTER;
        *pbstrResult = nullptr;
        std::u16string p;
        if (!safe_read_wstr(Path, &p, true)) return E_INVALIDARG;
        if (p.empty()) p = u".";
        *pbstrResult = alloc_bstr(fso_full_path(p));
        return *pbstrResult ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetTempName(BSTR *pbstrResult) override
    {
        if (!pbstrResult || !tt_mem_writable(pbstrResult, sizeof(BSTR))) return E_POINTER;
        static uint32_t seq = 1;
        uint32_t id = __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);
        char buf[32];
        snprintf(buf, sizeof buf, "rad%05X.tmp", (unsigned)(id & 0xFFFFFu));
        *pbstrResult = alloc_bstr(ascii_to_u16(buf));
        return *pbstrResult ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI DriveExists(BSTR DriveSpec, VARIANT_BOOL *pfExists) override
    {
        if (!pfExists || !tt_mem_writable(pfExists, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfExists = VARIANT_FALSE;
        std::u16string d;
        if (!safe_read_wstr(DriveSpec, &d, true) || d.empty()) return S_OK;
        char16_t ch = d[0];
        if (ch >= 'a' && ch <= 'z') ch = (char16_t)(ch - 32);
        if (ch < 'A' || ch > 'Z') return S_OK;
        auto gld = lookup_fn<DWORD (WINAPI *)()>("kernel32", "GetLogicalDrives");
        if (gld && (gld() & (1u << (ch - 'A')))) *pfExists = VARIANT_TRUE;
        return S_OK;
    }
    HRESULT WINAPI FileExists(BSTR FileSpec, VARIANT_BOOL *pfExists) override
    {
        if (!pfExists || !tt_mem_writable(pfExists, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfExists = VARIANT_FALSE;
        std::u16string p;
        if (!safe_read_wstr(FileSpec, &p, true) || p.empty()) return S_OK;
        auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
        DWORD a = gfa ? gfa(reinterpret_cast<const WCHAR *>(p.c_str())) : ~0u;
        if (a != ~0u && !(a & 0x10u)) *pfExists = VARIANT_TRUE;
        return S_OK;
    }
    HRESULT WINAPI FolderExists(BSTR FolderSpec, VARIANT_BOOL *pfExists) override
    {
        if (!pfExists || !tt_mem_writable(pfExists, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfExists = VARIANT_FALSE;
        std::u16string p;
        if (!safe_read_wstr(FolderSpec, &p, true) || p.empty()) return S_OK;
        auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
        DWORD a = gfa ? gfa(reinterpret_cast<const WCHAR *>(p.c_str())) : ~0u;
        if (a != ~0u && (a & 0x10u)) *pfExists = VARIANT_TRUE;
        return S_OK;
    }
    HRESULT WINAPI GetDrive(BSTR DriveSpec, IDrive_ **ppdrive) override
    {
        if (!ppdrive || !tt_mem_writable(ppdrive, sizeof(void *))) return E_POINTER;
        *ppdrive = nullptr;
        std::u16string d;
        if (!safe_read_wstr(DriveSpec, &d, false) || d.empty()) return E_INVALIDARG;
        char16_t ch = d[0];
        if (ch >= 'a' && ch <= 'z') ch = (char16_t)(ch - 32);
        bool valid_spec = (ch >= 'A' && ch <= 'Z') &&
                          (d.size() == 1 ||
                           (d.size() == 2 && d[1] == ':') ||
                           (d.size() == 3 && d[1] == ':' && (d[2] == '\\' || d[2] == '/')));
        if (!valid_spec) return E_INVALIDARG;
        auto gld = lookup_fn<DWORD (WINAPI *)()>("kernel32", "GetLogicalDrives");
        if (!gld || !(gld() & (1u << (ch - 'A')))) return CTL_E_PATHNOTFOUND_;
        std::u16string root;
        root.push_back(ch); root.push_back(':'); root.push_back('\\');
        *ppdrive = make_drive(root);
        return S_OK;
    }
    HRESULT WINAPI GetFile(BSTR FilePath, IFile_ **ppfile) override
    {
        if (!ppfile || !tt_mem_writable(ppfile, sizeof(void *))) return E_POINTER;
        *ppfile = nullptr;
        std::u16string p;
        if (!safe_read_wstr(FilePath, &p, false) || p.empty()) return E_INVALIDARG;
        std::u16string full = fso_full_path(p);
        auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
        DWORD a = gfa ? gfa(reinterpret_cast<const WCHAR *>(full.c_str())) : ~0u;
        if (a == ~0u || (a & 0x10u)) return CTL_E_FILENOTFOUND_;
        *ppfile = make_file(full);
        return S_OK;
    }
    HRESULT WINAPI GetFolder(BSTR FolderPath, IFolder_ **ppfolder) override
    {
        if (!ppfolder || !tt_mem_writable(ppfolder, sizeof(void *))) return E_POINTER;
        *ppfolder = nullptr;
        std::u16string p;
        if (!safe_read_wstr(FolderPath, &p, false) || p.empty()) return E_INVALIDARG;
        std::u16string full = fso_full_path(p);
        auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
        DWORD a = gfa ? gfa(reinterpret_cast<const WCHAR *>(full.c_str())) : ~0u;
        if (a == ~0u || !(a & 0x10u)) return CTL_E_PATHNOTFOUND_;
        *ppfolder = make_folder(full);
        return S_OK;
    }
    HRESULT WINAPI GetSpecialFolder(LONG SpecialFolder, IFolder_ **ppfolder) override
    {
        if (!ppfolder || !tt_mem_writable(ppfolder, sizeof(void *))) return E_POINTER;
        *ppfolder = nullptr;
        WCHAR buf[1024] = {};
        DWORD n = 0;
        if (SpecialFolder == 0) { /* WindowsFolder */
            auto fn = lookup_fn<UINT (WINAPI *)(WCHAR *, UINT)>("kernel32", "GetWindowsDirectoryW");
            if (fn) n = fn(buf, 1024);
        } else if (SpecialFolder == 1) { /* SystemFolder */
            auto fn = lookup_fn<UINT (WINAPI *)(WCHAR *, UINT)>("kernel32", "GetSystemDirectoryW");
            if (fn) n = fn(buf, 1024);
        } else if (SpecialFolder == 2) { /* TemporaryFolder */
            auto fn = lookup_fn<DWORD (WINAPI *)(DWORD, WCHAR *)>("kernel32", "GetTempPathW");
            if (fn) n = fn(1024, buf);
        } else {
            return E_INVALIDARG;
        }
        if (n == 0 || n >= 1024) return E_FAIL;
        *ppfolder = make_folder(std::u16string(reinterpret_cast<const char16_t *>(buf), n));
        return S_OK;
    }
    HRESULT WINAPI DeleteFile(BSTR FileSpec, VARIANT_BOOL Force) override
    {
        std::u16string p;
        if (!safe_read_wstr(FileSpec, &p, false) || p.empty()) return E_INVALIDARG;
        return fso_delete_file(p, Force != VARIANT_FALSE) ? S_OK : CTL_E_FILENOTFOUND_;
    }
    HRESULT WINAPI DeleteFolder(BSTR FolderSpec, VARIANT_BOOL Force) override
    {
        std::u16string p;
        if (!safe_read_wstr(FolderSpec, &p, false) || p.empty()) return E_INVALIDARG;
        if (is_sep(p.back())) return CTL_E_PATHNOTFOUND_;   /* as on Windows; "\\" would be the host's / */
        return delete_folder_recursive(fso_full_path(p), Force != VARIANT_FALSE) ? S_OK : CTL_E_PATHNOTFOUND_;
    }
    HRESULT WINAPI MoveFile(BSTR Source, BSTR Destination) override
    {
        std::u16string s, d;
        if (!safe_read_wstr(Source, &s, false) || !safe_read_wstr(Destination, &d, false) || s.empty() || d.empty())
            return E_INVALIDARG;
        auto mv = lookup_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("kernel32", "MoveFileExW");
        return (mv && mv(reinterpret_cast<const WCHAR *>(s.c_str()), reinterpret_cast<const WCHAR *>(d.c_str()), 0)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI MoveFolder(BSTR Source, BSTR Destination) override { return MoveFile(Source, Destination); }
    HRESULT WINAPI CopyFile(BSTR Source, BSTR Destination, VARIANT_BOOL OverWriteFiles) override
    {
        std::u16string s, d;
        if (!safe_read_wstr(Source, &s, false) || !safe_read_wstr(Destination, &d, false) || s.empty() || d.empty())
            return E_INVALIDARG;
        auto cp = lookup_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, BOOL)>("kernel32", "CopyFileW");
        return (cp && cp(reinterpret_cast<const WCHAR *>(s.c_str()), reinterpret_cast<const WCHAR *>(d.c_str()),
                         OverWriteFiles == VARIANT_FALSE ? TRUE : FALSE)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI CopyFolder(BSTR, BSTR, VARIANT_BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI CreateFolder(BSTR Path, IFolder_ **ppfolder) override
    {
        if (!ppfolder || !tt_mem_writable(ppfolder, sizeof(void *))) return E_POINTER;
        *ppfolder = nullptr;
        std::u16string p;
        if (!safe_read_wstr(Path, &p, false) || p.empty()) return E_INVALIDARG;
        std::u16string full = fso_full_path(p);
        auto cd = lookup_fn<BOOL (WINAPI *)(const WCHAR *, void *)>("kernel32", "CreateDirectoryW");
        if (!cd || !cd(reinterpret_cast<const WCHAR *>(full.c_str()), nullptr)) return CTL_E_FILEALREADYEXISTS_;
        *ppfolder = make_folder(full);
        return S_OK;
    }
    HRESULT WINAPI CreateTextFile(BSTR FileName, VARIANT_BOOL Overwrite, VARIANT_BOOL Unicode, ITextStream_ **ppts) override
    {
        if (!ppts || !tt_mem_writable(ppts, sizeof(void *))) return E_POINTER;
        *ppts = nullptr;
        std::u16string fn;
        if (!safe_read_wstr(FileName, &fn, false) || fn.empty()) return E_INVALIDARG;
        if (Overwrite == VARIANT_FALSE) {
            auto gfa = lookup_fn<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW");
            if (gfa && gfa(reinterpret_cast<const WCHAR *>(fn.c_str())) != ~0u) return CTL_E_FILEALREADYEXISTS_;
        }
        return open_text_stream_file(fn, 2 /* ForWriting */, true, Unicode ? -1 : 0, ppts);
    }
    HRESULT WINAPI OpenTextFile(BSTR FileName, LONG IOMode, VARIANT_BOOL Create, LONG Format, ITextStream_ **ppts) override
    {
        if (!ppts || !tt_mem_writable(ppts, sizeof(void *))) return E_POINTER;
        *ppts = nullptr;
        std::u16string fn;
        if (!safe_read_wstr(FileName, &fn, false) || fn.empty()) return E_INVALIDARG;
        return open_text_stream_file(fn, IOMode, Create != VARIANT_FALSE, Format, ppts);
    }
    HRESULT WINAPI GetStandardStream(LONG StandardStreamType, VARIANT_BOOL Unicode, ITextStream_ **ppts) override
    {
        if (!ppts || !tt_mem_writable(ppts, sizeof(void *))) return E_POINTER;
        *ppts = nullptr;
        DWORD std_id = 0;
        LONG mode = 1;
        if (StandardStreamType == 0) { std_id = (DWORD)-10; mode = 1; }
        else if (StandardStreamType == 1) { std_id = (DWORD)-11; mode = 2; }
        else if (StandardStreamType == 2) { std_id = (DWORD)-12; mode = 2; }
        else return E_INVALIDARG;
        auto gsh = lookup_fn<HANDLE (WINAPI *)(DWORD)>("kernel32", "GetStdHandle");
        HANDLE h = gsh ? gsh(std_id) : (HANDLE)(LONG_PTR)-1;
        if (!h || h == (HANDLE)(LONG_PTR)-1) return E_FAIL;
        auto *ts = new (std::nothrow) FileTextStreamObj(h, mode, Unicode != VARIANT_FALSE, false);
        if (!ts) return E_OUTOFMEMORY;
        *ppts = ts;
        return S_OK;
    }
    HRESULT WINAPI GetFileVersion(BSTR FileName, BSTR *FileVersion) override
    {
        if (!FileVersion || !tt_mem_writable(FileVersion, sizeof(BSTR))) return E_POINTER;
        *FileVersion = nullptr;
        std::u16string fn;
        if (!safe_read_wstr(FileName, &fn, false)) return E_INVALIDARG;
        *FileVersion = tt_SysAllocStringLen(nullptr, 0);
        return S_OK;
    }
};

/* --- Scripting.Encoder --- */

class ScriptEncoderObj final : public IScriptEncoder_ {
    LONG refs_ = 1;
    ProvideClassInfoTearOff pci_{ static_cast<IScriptEncoder_ *>(this), &CLSID_Encoder_, "Encoder" };
    ~ScriptEncoderObj() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IScriptEncoder_) {
            AddRef();
            *out = static_cast<IScriptEncoder_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = { { "EncodeScriptFile", 0 } };
        return lookup_dispids(kNames, 1, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI EncodeScriptFile(BSTR szExt, BSTR bstrStreamIn, LONG, BSTR, BSTR *pbstrStreamOut) override
    {
        if (!pbstrStreamOut || !tt_mem_writable(pbstrStreamOut, sizeof(BSTR))) return E_POINTER;
        *pbstrStreamOut = nullptr;
        std::u16string ext, in;
        if (!safe_read_wstr(szExt, &ext, true) || !safe_read_wstr(bstrStreamIn, &in, true)) return E_INVALIDARG;
        *pbstrStreamOut = alloc_bstr(in);
        return *pbstrStreamOut ? S_OK : E_OUTOFMEMORY;
    }
};

/* ================================================================== 2. wshom.ocx (5 classes) */

struct IWshCollection_ : IDispatch {
    virtual HRESULT WINAPI Item(VARIANT *Index, VARIANT *out_Value) = 0;
    virtual HRESULT WINAPI Count(LONG *out_Count) = 0;
    virtual HRESULT WINAPI get_length(LONG *out_Count) = 0;
    virtual HRESULT WINAPI _NewEnum(IUnknown **out_Enum) = 0;
};

struct IWshEnvironment_ : IDispatch {
    virtual HRESULT WINAPI get_Item(BSTR Name, BSTR *out_Value) = 0;
    virtual HRESULT WINAPI put_Item(BSTR Name, BSTR Value) = 0;
    virtual HRESULT WINAPI Count(LONG *out_Count) = 0;
    virtual HRESULT WINAPI get_length(LONG *out_Count) = 0;
    virtual HRESULT WINAPI _NewEnum(IUnknown **out_Enum) = 0;
    virtual HRESULT WINAPI Remove(BSTR Name) = 0;
};

struct IWshExec_ : IDispatch {
    virtual HRESULT WINAPI get_Status(LONG *Status) = 0;
    virtual HRESULT WINAPI get_StdIn(ITextStream_ **stream) = 0;
    virtual HRESULT WINAPI get_StdOut(ITextStream_ **stream) = 0;
    virtual HRESULT WINAPI get_StdErr(ITextStream_ **stream) = 0;
    virtual HRESULT WINAPI get_ProcessID(int32_t *pid) = 0;
    virtual HRESULT WINAPI get_ExitCode(int32_t *code) = 0;
    virtual HRESULT WINAPI Terminate() = 0;
};

struct IWshShortcut_ : IDispatch {
    virtual HRESULT WINAPI get_FullName(BSTR *name) = 0;
    virtual HRESULT WINAPI get_Arguments(BSTR *Arguments) = 0;
    virtual HRESULT WINAPI put_Arguments(BSTR Arguments) = 0;
    virtual HRESULT WINAPI get_Description(BSTR *Description) = 0;
    virtual HRESULT WINAPI put_Description(BSTR Description) = 0;
    virtual HRESULT WINAPI get_Hotkey(BSTR *HotKey) = 0;
    virtual HRESULT WINAPI put_Hotkey(BSTR HotKey) = 0;
    virtual HRESULT WINAPI get_IconLocation(BSTR *IconPath) = 0;
    virtual HRESULT WINAPI put_IconLocation(BSTR IconPath) = 0;
    virtual HRESULT WINAPI put_RelativePath(BSTR rhs) = 0;
    virtual HRESULT WINAPI get_TargetPath(BSTR *Path) = 0;
    virtual HRESULT WINAPI put_TargetPath(BSTR Path) = 0;
    virtual HRESULT WINAPI get_WindowStyle(int32_t *ShowCmd) = 0;
    virtual HRESULT WINAPI put_WindowStyle(int32_t ShowCmd) = 0;
    virtual HRESULT WINAPI get_WorkingDirectory(BSTR *WorkingDirectory) = 0;
    virtual HRESULT WINAPI put_WorkingDirectory(BSTR WorkingDirectory) = 0;
    virtual HRESULT WINAPI Load(BSTR PathLink) = 0;
    virtual HRESULT WINAPI Save() = 0;
};

struct IWshShell_ : IDispatch {
    virtual HRESULT WINAPI get_SpecialFolders(IWshCollection_ **out_Folders) = 0;
    virtual HRESULT WINAPI get_Environment(VARIANT *Type, IWshEnvironment_ **out_Env) = 0;
    virtual HRESULT WINAPI Run(BSTR Command, VARIANT *WindowStyle, VARIANT *WaitOnReturn, int32_t *out_ExitCode) = 0;
    virtual HRESULT WINAPI Popup(BSTR Text, VARIANT *SecondsToWait, VARIANT *Title, VARIANT *Type, int32_t *out_Button) = 0;
    virtual HRESULT WINAPI CreateShortcut(BSTR PathLink, IDispatch **out_Shortcut) = 0;
    virtual HRESULT WINAPI ExpandEnvironmentStrings(BSTR Src, BSTR *out_Dst) = 0;
    virtual HRESULT WINAPI RegRead(BSTR Name, VARIANT *out_Value) = 0;
    virtual HRESULT WINAPI RegWrite(BSTR Name, VARIANT *Value, VARIANT *Type) = 0;
    virtual HRESULT WINAPI RegDelete(BSTR Name) = 0;
};

struct IWshShell2_ : IWshShell_ {
    virtual HRESULT WINAPI LogEvent(VARIANT *Type, BSTR Message, BSTR Target, VARIANT_BOOL *out_Success) = 0;
    virtual HRESULT WINAPI AppActivate(VARIANT *App, VARIANT *Wait, VARIANT_BOOL *out_Success) = 0;
    virtual HRESULT WINAPI SendKeys(BSTR Keys, VARIANT *Wait) = 0;
};

struct IWshShell3_ : IWshShell2_ {
    virtual HRESULT WINAPI Exec(BSTR Command, IWshExec_ **out_Exec) = 0;
    virtual HRESULT WINAPI get_CurrentDirectory(BSTR *out_Directory) = 0;
    virtual HRESULT WINAPI put_CurrentDirectory(BSTR out_Directory) = 0;
};

struct IWshNetwork_ : IDispatch {
    virtual HRESULT WINAPI get_UserDomain(BSTR *out_UserDomain) = 0;
    virtual HRESULT WINAPI get_UserName(BSTR *out_UserName) = 0;
    virtual HRESULT WINAPI get_UserProfile(BSTR *out_UserProfile) = 0;
    virtual HRESULT WINAPI get_ComputerName(BSTR *out_ComputerName) = 0;
    virtual HRESULT WINAPI get_Organization(BSTR *out_Organization) = 0;
    virtual HRESULT WINAPI get_Site(BSTR *out_Site) = 0;
    virtual HRESULT WINAPI MapNetworkDrive(BSTR LocalName, BSTR RemoteName, VARIANT *UpdateProfile, VARIANT *UserName, VARIANT *Password) = 0;
    virtual HRESULT WINAPI RemoveNetworkDrive(BSTR Name, VARIANT *Force, VARIANT *UpdateProfile) = 0;
    virtual HRESULT WINAPI EnumNetworkDrives(IWshCollection_ **out_Enum) = 0;
    virtual HRESULT WINAPI AddPrinterConnection(BSTR LocalName, BSTR RemoteName, VARIANT *UpdateProfile, VARIANT *UserName, VARIANT *Password) = 0;
    virtual HRESULT WINAPI RemovePrinterConnection(BSTR Name, VARIANT *Force, VARIANT *UpdateProfile) = 0;
    virtual HRESULT WINAPI EnumPrinterConnections(IWshCollection_ **out_Enum) = 0;
    virtual HRESULT WINAPI SetDefaultPrinter(BSTR Name) = 0;
};

struct IWshNetwork2_ : IWshNetwork_ {
    virtual HRESULT WINAPI AddWindowsPrinterConnection(BSTR PrinterName, BSTR DriverName, BSTR Port) = 0;
};

class WshCollectionObj final : public IWshCollection_ {
    LONG refs_ = 1;
    bool special_folders_ = false;
    std::vector<std::pair<std::u16string, std::u16string>> items_;
    ProvideClassInfoTearOff pci_{ static_cast<IWshCollection_ *>(this), &IID_IWshCollection_, "IWshCollection" };
    ~WshCollectionObj() = default;

    static std::u16string query_csidl(int csidl)
    {
        auto shg = lookup_fn<HRESULT (WINAPI *)(HWND, int, HANDLE, DWORD, WCHAR *)>("shell32", "SHGetFolderPathW");
        WCHAR buf[1024] = {};
        if (shg && shg(nullptr, csidl, nullptr, 0, buf) >= 0) {
            return std::u16string(reinterpret_cast<const char16_t *>(buf));
        }
        return std::u16string();
    }

public:
    explicit WshCollectionObj(bool special_folders = false) : special_folders_(special_folders)
    {
        if (special_folders_) {
            struct SfMap { const char *name; int csidl; };
            static const SfMap kMap[] = {
                { "AllUsersDesktop",   0x0019 }, { "AllUsersStartMenu", 0x0016 },
                { "AllUsersPrograms",  0x0017 }, { "AllUsersStartup",   0x0018 },
                { "Desktop",           0x0010 }, { "Favorites",         0x0006 },
                { "Fonts",             0x0014 }, { "MyDocuments",       0x0005 },
                { "NetHood",           0x0013 }, { "PrintHood",         0x001B },
                { "Programs",          0x0002 }, { "Recent",            0x0008 },
                { "SendTo",            0x0009 }, { "StartMenu",         0x000B },
                { "Startup",           0x0007 }, { "Templates",         0x0015 },
                { "AppData",           0x001A },
            };
            for (const auto &e : kMap) {
                items_.push_back({ ascii_to_u16(e.name), query_csidl(e.csidl) });
            }
        }
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IWshCollection_) {
            AddRef();
            *out = static_cast<IWshCollection_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (i != 0) return DISP_E_BADINDEX;
        *ti = new (std::nothrow) CoclassTypeInfoObj(IID_IWshCollection_, ascii_to_u16("IWshCollection"), 4 /* TKIND_DISPATCH */);
        return *ti ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = { { "Item", 0 }, { "Count", 1 }, { "length", 2 }, { "_NewEnum", -4 } };
        return lookup_dispids(kNames, 4, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI Item(VARIANT *Index, VARIANT *out_Value) override
    {
        if (!out_Value || !tt_mem_writable(out_Value, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(out_Value);
        VARIANT v;
        if (deref_variant(Index, &v) < 0) return E_INVALIDARG;
        if (v.vt == VT_BSTR) {
            std::u16string nm;
            if (!safe_read_wstr(v.bstrVal, &nm, true)) return E_INVALIDARG;
            for (const auto &kv : items_) {
                if (ascii_ieq(kv.first, nm)) {
                    BSTR b = alloc_bstr(kv.second);
                    if (!b) return E_OUTOFMEMORY;
                    out_Value->vt = VT_BSTR;
                    out_Value->bstrVal = b;
                    return S_OK;
                }
            }
            BSTR b = tt_SysAllocStringLen(nullptr, 0);
            if (!b) return E_OUTOFMEMORY;
            out_Value->vt = VT_BSTR;
            out_Value->bstrVal = b;
            return S_OK;
        }
        LONG idx = -1;
        if (variant_to_i4(&v, &idx) < 0 || idx < 0 || (size_t)idx >= items_.size()) return E_INVALIDARG;
        BSTR b = alloc_bstr(items_[(size_t)idx].second);
        if (!b) return E_OUTOFMEMORY;
        out_Value->vt = VT_BSTR;
        out_Value->bstrVal = b;
        return S_OK;
    }
    HRESULT WINAPI Count(LONG *out_Count) override
    {
        if (!out_Count || !tt_mem_writable(out_Count, sizeof(LONG))) return E_POINTER;
        *out_Count = (LONG)items_.size();
        return S_OK;
    }
    HRESULT WINAPI get_length(LONG *out_Count) override { return Count(out_Count); }
    HRESULT WINAPI _NewEnum(IUnknown **out_Enum) override
    {
        if (!out_Enum || !tt_mem_writable(out_Enum, sizeof(void *))) return E_POINTER;
        std::vector<VARIANT> vars;
        for (const auto &kv : items_) {
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = VT_BSTR;
            v.bstrVal = alloc_bstr(kv.second);
            vars.push_back(v);
        }
        VariantEnum *en = new (std::nothrow) VariantEnum(std::move(vars));
        if (!en) {
            for (VARIANT &x : vars) tt_VariantClear(&x);
            *out_Enum = nullptr;
            return E_OUTOFMEMORY;
        }
        *out_Enum = en;
        return S_OK;
    }
};

class WshEnvironmentObj final : public IWshEnvironment_ {
    LONG refs_ = 1;
    ProvideClassInfoTearOff pci_{ static_cast<IWshEnvironment_ *>(this), &IID_IWshEnvironment_, "IWshEnvironment" };
    ~WshEnvironmentObj() = default;

    static std::vector<std::u16string> snapshot_env()
    {
        std::vector<std::u16string> out;
        auto ges = lookup_fn<WCHAR *(WINAPI *)()>("kernel32", "GetEnvironmentStringsW");
        auto fes = lookup_fn<BOOL (WINAPI *)(WCHAR *)>("kernel32", "FreeEnvironmentStringsW");
        if (!ges) return out;
        WCHAR *block = ges();
        if (!block) return out;
        const WCHAR *p = block;
        while (*p) {
            size_t len = tt_wcslen(p);
            out.emplace_back(reinterpret_cast<const char16_t *>(p), len);
            p += len + 1;
        }
        if (fes) fes(block);
        return out;
    }

public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IWshEnvironment_) {
            AddRef();
            *out = static_cast<IWshEnvironment_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (i != 0) return DISP_E_BADINDEX;
        *ti = new (std::nothrow) CoclassTypeInfoObj(IID_IWshEnvironment_, ascii_to_u16("IWshEnvironment"), 4 /* TKIND_DISPATCH */);
        return *ti ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = { { "Item", 0 }, { "Count", 1 }, { "length", 2 }, { "Remove", 0x3e9 }, { "_NewEnum", -4 } };
        return lookup_dispids(kNames, 5, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Item(BSTR Name, BSTR *out_Value) override
    {
        if (!out_Value || !tt_mem_writable(out_Value, sizeof(BSTR))) return E_POINTER;
        *out_Value = nullptr;
        std::u16string nm;
        if (!safe_read_wstr(Name, &nm, true)) return E_INVALIDARG;
        if (nm.empty()) { *out_Value = tt_SysAllocStringLen(nullptr, 0); return *out_Value ? S_OK : E_OUTOFMEMORY; }
        auto gev = lookup_fn<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>("kernel32", "GetEnvironmentVariableW");
        if (!gev) { *out_Value = tt_SysAllocStringLen(nullptr, 0); return *out_Value ? S_OK : E_OUTOFMEMORY; }
        DWORD need = gev(reinterpret_cast<const WCHAR *>(nm.c_str()), nullptr, 0);
        if (need == 0) { *out_Value = tt_SysAllocStringLen(nullptr, 0); return *out_Value ? S_OK : E_OUTOFMEMORY; }
        for (int attempt = 0; attempt < 4; attempt++) {
            if (need > kMaxGuestStr) return E_OUTOFMEMORY;
            std::vector<WCHAR> buf(need);
            DWORD got = gev(reinterpret_cast<const WCHAR *>(nm.c_str()), buf.data(), need);
            if (got == 0) { *out_Value = tt_SysAllocStringLen(nullptr, 0); return *out_Value ? S_OK : E_OUTOFMEMORY; }
            if (got < buf.size()) {
                *out_Value = tt_SysAllocStringLen(buf.data(), (UINT)got);
                return *out_Value ? S_OK : E_OUTOFMEMORY;
            }
            need = got;
        }
        return E_FAIL;
    }
    HRESULT WINAPI put_Item(BSTR Name, BSTR Value) override
    {
        std::u16string nm, val;
        if (!safe_read_wstr(Name, &nm, false) || nm.empty() || !safe_read_wstr(Value, &val, true)) return E_INVALIDARG;
        auto sev = lookup_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *)>("kernel32", "SetEnvironmentVariableW");
        return (sev && sev(reinterpret_cast<const WCHAR *>(nm.c_str()), reinterpret_cast<const WCHAR *>(val.c_str()))) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI Count(LONG *out_Count) override
    {
        if (!out_Count || !tt_mem_writable(out_Count, sizeof(LONG))) return E_POINTER;
        *out_Count = (LONG)snapshot_env().size();
        return S_OK;
    }
    HRESULT WINAPI get_length(LONG *out_Count) override { return Count(out_Count); }
    HRESULT WINAPI _NewEnum(IUnknown **out_Enum) override
    {
        if (!out_Enum || !tt_mem_writable(out_Enum, sizeof(void *))) return E_POINTER;
        std::vector<VARIANT> vars;
        for (const auto &s : snapshot_env()) {
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = VT_BSTR;
            v.bstrVal = alloc_bstr(s);
            vars.push_back(v);
        }
        VariantEnum *en = new (std::nothrow) VariantEnum(std::move(vars));
        if (!en) {
            for (VARIANT &x : vars) tt_VariantClear(&x);
            *out_Enum = nullptr;
            return E_OUTOFMEMORY;
        }
        *out_Enum = en;
        return S_OK;
    }
    HRESULT WINAPI Remove(BSTR Name) override
    {
        std::u16string nm;
        if (!safe_read_wstr(Name, &nm, false) || nm.empty()) return E_INVALIDARG;
        auto sev = lookup_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *)>("kernel32", "SetEnvironmentVariableW");
        return (sev && sev(reinterpret_cast<const WCHAR *>(nm.c_str()), nullptr)) ? S_OK : E_FAIL;
    }
};

class WshExecObj final : public IWshExec_ {
    LONG refs_ = 1;
    LONG status_ = 1; /* WshFinished */
    int32_t pid_ = 0;
    int32_t exit_code_ = 0;
    ProvideClassInfoTearOff pci_{ static_cast<IWshExec_ *>(this), &IID_IWshExec_, "IWshExec" };
    ~WshExecObj() = default;
public:
    WshExecObj() = default;
    WshExecObj(LONG st, int32_t pid, int32_t code) : status_(st), pid_(pid), exit_code_(code) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IWshExec_) {
            AddRef();
            *out = static_cast<IWshExec_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (i != 0) return DISP_E_BADINDEX;
        *ti = new (std::nothrow) CoclassTypeInfoObj(IID_IWshExec_, ascii_to_u16("IWshExec"), 4 /* TKIND_DISPATCH */);
        return *ti ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Status", 1 }, { "StdIn", 3 }, { "StdOut", 4 }, { "StdErr", 5 },
            { "ProcessID", 6 }, { "ExitCode", 7 }, { "Terminate", 8 },
        };
        return lookup_dispids(kNames, 7, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Status(LONG *Status) override
    {
        if (!Status || !tt_mem_writable(Status, sizeof(LONG))) return E_POINTER;
        *Status = __atomic_load_n(&status_, __ATOMIC_ACQUIRE);
        return S_OK;
    }
    HRESULT WINAPI get_StdIn(ITextStream_ **stream) override
    {
        if (!stream || !tt_mem_writable(stream, sizeof(void *))) return E_POINTER;
        auto *ts = new (std::nothrow) FileTextStreamObj((HANDLE)(LONG_PTR)-1, 2, false, false);
        if (!ts) { *stream = nullptr; return E_OUTOFMEMORY; }
        *stream = ts;
        return S_OK;
    }
    HRESULT WINAPI get_StdOut(ITextStream_ **stream) override
    {
        if (!stream || !tt_mem_writable(stream, sizeof(void *))) return E_POINTER;
        auto *ts = new (std::nothrow) FileTextStreamObj((HANDLE)(LONG_PTR)-1, 1, false, false);
        if (!ts) { *stream = nullptr; return E_OUTOFMEMORY; }
        *stream = ts;
        return S_OK;
    }
    HRESULT WINAPI get_StdErr(ITextStream_ **stream) override
    {
        if (!stream || !tt_mem_writable(stream, sizeof(void *))) return E_POINTER;
        auto *ts = new (std::nothrow) FileTextStreamObj((HANDLE)(LONG_PTR)-1, 1, false, false);
        if (!ts) { *stream = nullptr; return E_OUTOFMEMORY; }
        *stream = ts;
        return S_OK;
    }
    HRESULT WINAPI get_ProcessID(int32_t *pid) override
    {
        if (!pid || !tt_mem_writable(pid, sizeof(int32_t))) return E_POINTER;
        *pid = pid_;
        return S_OK;
    }
    HRESULT WINAPI get_ExitCode(int32_t *code) override
    {
        if (!code || !tt_mem_writable(code, sizeof(int32_t))) return E_POINTER;
        *code = exit_code_;
        return S_OK;
    }
    HRESULT WINAPI Terminate() override { __atomic_store_n(&status_, 1, __ATOMIC_RELEASE); return S_OK; }
};

class WshShortcutObj final : public IWshShortcut_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string full_name_;
    std::u16string args_;
    std::u16string desc_;
    std::u16string hotkey_;
    std::u16string icon_;
    std::u16string target_;
    std::u16string work_dir_;
    int32_t window_style_ = 1; /* SW_SHOWNORMAL */
    ProvideClassInfoTearOff pci_{ static_cast<IWshShortcut_ *>(this), &IID_IWshShortcut_, "IWshShortcut" };

    ~WshShortcutObj() { pthread_mutex_destroy(&mu_); }

public:
    explicit WshShortcutObj(std::u16string path) : full_name_(std::move(path)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IWshShortcut_) {
            AddRef();
            *out = static_cast<IWshShortcut_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (i != 0) return DISP_E_BADINDEX;
        *ti = new (std::nothrow) CoclassTypeInfoObj(IID_IWshShortcut_, ascii_to_u16("IWshShortcut"), 4 /* TKIND_DISPATCH */);
        return *ti ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "FullName", 0 }, { "Arguments", 0x3e8 }, { "Description", 0x3e9 }, { "Hotkey", 0x3ea },
            { "IconLocation", 0x3eb }, { "RelativePath", 0x3ec }, { "TargetPath", 0x3ed },
            { "WindowStyle", 0x3ee }, { "WorkingDirectory", 0x3ef }, { "Load", 0x7d0 }, { "Save", 0x7d1 },
        };
        return lookup_dispids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_FullName(BSTR *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = full_name_; pthread_mutex_unlock(&mu_);
        *name = alloc_bstr(s);
        return *name ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_Arguments(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = args_; pthread_mutex_unlock(&mu_);
        *v = alloc_bstr(s);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_Arguments(BSTR v) override
    {
        std::u16string s;
        if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); args_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Description(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = desc_; pthread_mutex_unlock(&mu_);
        *v = alloc_bstr(s);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_Description(BSTR v) override
    {
        std::u16string s;
        if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); desc_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Hotkey(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = hotkey_; pthread_mutex_unlock(&mu_);
        *v = alloc_bstr(s);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_Hotkey(BSTR v) override
    {
        std::u16string s;
        if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); hotkey_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_IconLocation(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = icon_; pthread_mutex_unlock(&mu_);
        *v = alloc_bstr(s);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_IconLocation(BSTR v) override
    {
        std::u16string s;
        if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); icon_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_RelativePath(BSTR) override { return S_OK; }
    HRESULT WINAPI get_TargetPath(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = target_; pthread_mutex_unlock(&mu_);
        *v = alloc_bstr(s);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_TargetPath(BSTR v) override
    {
        std::u16string s;
        if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); target_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_WindowStyle(int32_t *ShowCmd) override
    {
        if (!ShowCmd || !tt_mem_writable(ShowCmd, sizeof(int32_t))) return E_POINTER;
        pthread_mutex_lock(&mu_); *ShowCmd = window_style_; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_WindowStyle(int32_t ShowCmd) override
    {
        pthread_mutex_lock(&mu_); window_style_ = ShowCmd; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_WorkingDirectory(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = work_dir_; pthread_mutex_unlock(&mu_);
        *v = alloc_bstr(s);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_WorkingDirectory(BSTR v) override
    {
        std::u16string s;
        if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); work_dir_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Load(BSTR PathLink) override
    {
        std::u16string s;
        if (!safe_read_wstr(PathLink, &s, false) || s.empty()) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); full_name_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Save() override
    {
        std::u16string fn, args, desc, icon, target, wd;
        int32_t style = 1;
        pthread_mutex_lock(&mu_);
        fn = full_name_; args = args_; desc = desc_; icon = icon_;
        target = target_; wd = work_dir_; style = window_style_;
        pthread_mutex_unlock(&mu_);

        if (fn.empty()) return E_FAIL;
        void *pv = nullptr;
        HRESULT hr = tt_com_create(CLSID_ShellLink_, IID_IShellLinkW_, &pv);
        if (hr < 0 || !pv) return E_FAIL;
        IShellLinkW_ *sl = static_cast<IShellLinkW_ *>(pv);
        if (!target.empty()) sl->SetPath(reinterpret_cast<const WCHAR *>(target.c_str()));
        if (!args.empty()) sl->SetArguments(reinterpret_cast<const WCHAR *>(args.c_str()));
        if (!desc.empty()) sl->SetDescription(reinterpret_cast<const WCHAR *>(desc.c_str()));
        if (!wd.empty()) sl->SetWorkingDirectory(reinterpret_cast<const WCHAR *>(wd.c_str()));
        sl->SetShowCmd(style);
        if (!icon.empty()) {
            size_t comma = icon.rfind(u',');
            int idx = 0;
            std::u16string ip = icon;
            if (comma != std::u16string::npos) {
                std::string num = u16_to_utf8(icon.substr(comma + 1));
                idx = (int)strtol(num.c_str(), nullptr, 10);
                ip = icon.substr(0, comma);
            }
            sl->SetIconLocation(reinterpret_cast<const WCHAR *>(ip.c_str()), idx);
        }
        void *pf_pv = nullptr;
        hr = sl->QueryInterface(IID_IPersistFile_, &pf_pv);
        if (hr >= 0 && pf_pv) {
            IPersistFile_ *pf = static_cast<IPersistFile_ *>(pf_pv);
            hr = pf->Save(reinterpret_cast<const WCHAR *>(fn.c_str()), TRUE);
            pf->Release();
        }
        sl->Release();
        return hr;
    }
};

static bool parse_wsh_reg_path(const std::u16string &full, HANDLE *hive_out, std::u16string *subkey_out,
                               std::u16string *val_out, bool *is_key_out)
{
    size_t slash = full.find(u'\\');
    if (slash == std::u16string::npos) return false;
    std::u16string root = full.substr(0, slash);
    HANDLE h = nullptr;
    if (ascii_ieq_cstr(root, "HKCR") || ascii_ieq_cstr(root, "HKEY_CLASSES_ROOT"))
        h = (HANDLE)(ULONG_PTR)0x80000000u;
    else if (ascii_ieq_cstr(root, "HKCU") || ascii_ieq_cstr(root, "HKEY_CURRENT_USER"))
        h = (HANDLE)(ULONG_PTR)0x80000001u;
    else if (ascii_ieq_cstr(root, "HKLM") || ascii_ieq_cstr(root, "HKEY_LOCAL_MACHINE"))
        h = (HANDLE)(ULONG_PTR)0x80000002u;
    else if (ascii_ieq_cstr(root, "HKU") || ascii_ieq_cstr(root, "HKEY_USERS"))
        h = (HANDLE)(ULONG_PTR)0x80000003u;
    else if (ascii_ieq_cstr(root, "HKCC") || ascii_ieq_cstr(root, "HKEY_CURRENT_CONFIG"))
        h = (HANDLE)(ULONG_PTR)0x80000005u;
    else
        return false;

    std::u16string rest = full.substr(slash + 1);
    *hive_out = h;
    if (rest.empty()) {
        *is_key_out = true;
        subkey_out->clear();
        val_out->clear();
    } else if (rest.back() == u'\\') {
        *is_key_out = true;
        *subkey_out = rest.substr(0, rest.size() - 1);
        val_out->clear();
    } else {
        *is_key_out = false;
        size_t last = rest.rfind(u'\\');
        if (last == std::u16string::npos) {
            subkey_out->clear();
            *val_out = rest;
        } else {
            *subkey_out = rest.substr(0, last);
            *val_out = rest.substr(last + 1);
        }
    }
    return true;
}

class WshShellObj final : public IWshShell3_ {
    LONG refs_ = 1;
    ProvideClassInfoTearOff pci_{ static_cast<IWshShell3_ *>(this), &IID_IWshShell3_, "IWshShell3" };
    ~WshShellObj() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ ||
            *riid == IID_IWshShell_ || *riid == IID_IWshShell2_ || *riid == IID_IWshShell3_) {
            AddRef();
            *out = static_cast<IWshShell3_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (i != 0) return DISP_E_BADINDEX;
        *ti = new (std::nothrow) CoclassTypeInfoObj(IID_IWshShell3_, ascii_to_u16("IWshShell3"), 4 /* TKIND_DISPATCH */);
        return *ti ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "SpecialFolders", 0x64 }, { "Environment", 0xc8 }, { "Run", 0x3e8 },
            { "Popup", 0x3e9 }, { "CreateShortcut", 0x3ea }, { "ExpandEnvironmentStrings", 0x3ee },
            { "RegRead", 0x7d0 }, { "RegWrite", 0x7d1 }, { "RegDelete", 0x7d2 },
            { "LogEvent", 0xbb8 }, { "AppActivate", 0xbc2 }, { "SendKeys", 0xbc3 },
            { "Exec", 0xbc4 }, { "CurrentDirectory", 0xbc5 },
        };
        return lookup_dispids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_SpecialFolders(IWshCollection_ **out_Folders) override
    {
        if (!out_Folders || !tt_mem_writable(out_Folders, sizeof(void *))) return E_POINTER;
        auto *col = new (std::nothrow) WshCollectionObj(true);
        if (!col) { *out_Folders = nullptr; return E_OUTOFMEMORY; }
        *out_Folders = col;
        return S_OK;
    }
    HRESULT WINAPI get_Environment(VARIANT *, IWshEnvironment_ **out_Env) override
    {
        if (!out_Env || !tt_mem_writable(out_Env, sizeof(void *))) return E_POINTER;
        auto *env = new (std::nothrow) WshEnvironmentObj();
        if (!env) { *out_Env = nullptr; return E_OUTOFMEMORY; }
        *out_Env = env;
        return S_OK;
    }
    HRESULT WINAPI Run(BSTR Command, VARIANT *, VARIANT *, int32_t *out_ExitCode) override
    {
        std::u16string cmd;
        if (!safe_read_wstr(Command, &cmd, false) || cmd.empty()) return E_INVALIDARG;
        if (out_ExitCode) {
            if (!tt_mem_writable(out_ExitCode, sizeof(int32_t))) return E_POINTER;
            *out_ExitCode = 0;
        }
        return S_OK;
    }
    HRESULT WINAPI Popup(BSTR Text, VARIANT *, VARIANT *, VARIANT *, int32_t *out_Button) override
    {
        std::u16string t;
        if (!safe_read_wstr(Text, &t, true)) return E_INVALIDARG;
        if (out_Button) {
            if (!tt_mem_writable(out_Button, sizeof(int32_t))) return E_POINTER;
            *out_Button = 1; /* IDOK */
        }
        return S_OK;
    }
    HRESULT WINAPI CreateShortcut(BSTR PathLink, IDispatch **out_Shortcut) override
    {
        if (!out_Shortcut || !tt_mem_writable(out_Shortcut, sizeof(void *))) return E_POINTER;
        *out_Shortcut = nullptr;
        std::u16string p;
        if (!safe_read_wstr(PathLink, &p, false) || p.empty()) return E_INVALIDARG;
        auto *sc = new (std::nothrow) WshShortcutObj(std::move(p));
        if (!sc) return E_OUTOFMEMORY;
        *out_Shortcut = sc;
        return S_OK;
    }
    HRESULT WINAPI ExpandEnvironmentStrings(BSTR Src, BSTR *out_Dst) override
    {
        if (!out_Dst || !tt_mem_writable(out_Dst, sizeof(BSTR))) return E_POINTER;
        *out_Dst = nullptr;
        std::u16string src;
        if (!safe_read_wstr(Src, &src, true)) return E_INVALIDARG;
        auto ees = lookup_fn<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>("kernel32", "ExpandEnvironmentStringsW");
        if (!ees) { *out_Dst = alloc_bstr(src); return S_OK; }
        DWORD need = ees(reinterpret_cast<const WCHAR *>(src.c_str()), nullptr, 0);
        if (need == 0) { *out_Dst = tt_SysAllocStringLen(nullptr, 0); return S_OK; }
        std::vector<WCHAR> buf(need);
        DWORD got = ees(reinterpret_cast<const WCHAR *>(src.c_str()), buf.data(), need);
        UINT len = (got > 0 && got <= need) ? (UINT)(got - 1) : 0;
        *out_Dst = tt_SysAllocStringLen(buf.data(), len);
        return *out_Dst ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI RegRead(BSTR Name, VARIANT *out_Value) override
    {
        if (!out_Value || !tt_mem_writable(out_Value, sizeof(VARIANT))) return E_POINTER;
        std::u16string nm;
        if (!safe_read_wstr(Name, &nm, false) || nm.empty()) return E_INVALIDARG;
        HANDLE hive = nullptr;
        std::u16string subkey, val;
        bool is_key = false;
        if (!parse_wsh_reg_path(nm, &hive, &subkey, &val, &is_key)) return (HRESULT)0x80070002;

        auto ropen  = lookup_fn<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExW");
        auto rquery = lookup_fn<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("advapi32", "RegQueryValueExW");
        auto rclose = lookup_fn<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey");
        if (!ropen || !rquery || !rclose) return E_FAIL;

        HANDLE hkey = nullptr;
        LONG err = ropen(hive, reinterpret_cast<const WCHAR *>(subkey.c_str()), 0, 0x20019 /* KEY_READ */, &hkey);
        if (err != 0) return (HRESULT)(0x80070000u | (err & 0xFFFFu));

        DWORD type = 0, cb = 0;
        const WCHAR *vname = is_key ? nullptr : reinterpret_cast<const WCHAR *>(val.c_str());
        err = rquery(hkey, vname, nullptr, &type, nullptr, &cb);
        if (err != 0) { rclose(hkey); return (HRESULT)(0x80070000u | (err & 0xFFFFu)); }

        std::vector<BYTE> data(cb ? cb : 2, 0);
        err = rquery(hkey, vname, nullptr, &type, data.data(), &cb);
        rclose(hkey);
        if (err != 0) return (HRESULT)(0x80070000u | (err & 0xFFFFu));

        if (type == 1 /* REG_SZ */ || type == 2 /* REG_EXPAND_SZ */) {
            size_t chars = cb / 2;
            const WCHAR *ws = reinterpret_cast<const WCHAR *>(data.data());
            while (chars > 0 && ws[chars - 1] == 0) chars--;
            std::u16string s(reinterpret_cast<const char16_t *>(ws), chars);
            if (type == 2) {
                BSTR expanded = nullptr;
                BSTR raw = alloc_bstr(s);
                if (raw && ExpandEnvironmentStrings(raw, &expanded) >= 0 && expanded) {
                    tt_SysFreeString(raw);
                    tt_VariantInit(out_Value);
                    out_Value->vt = VT_BSTR;
                    out_Value->bstrVal = expanded;
                    return S_OK;
                }
                if (raw) tt_SysFreeString(raw);
            }
            BSTR b = alloc_bstr(s);
            if (!b) return E_OUTOFMEMORY;
            tt_VariantInit(out_Value);
            out_Value->vt = VT_BSTR;
            out_Value->bstrVal = b;
            return S_OK;
        }
        if (type == 4 /* REG_DWORD */ && cb >= 4) {
            DWORD dv = 0;
            memcpy(&dv, data.data(), 4);
            tt_VariantInit(out_Value);
            out_Value->vt = VT_I4;
            out_Value->lVal = (LONG)dv;
            return S_OK;
        }
        if (type == 3 /* REG_BINARY */) {
            std::vector<VARIANT> bytes;
            bytes.reserve(cb);
            for (DWORD i = 0; i < cb; i++) {
                VARIANT b;
                tt_VariantInit(&b);
                b.vt = VT_UI1;
                b.bVal = data[i];
                bytes.push_back(b);
            }
            SAFEARRAY *sa = make_variant_safearray(bytes);
            if (!sa) return E_OUTOFMEMORY;
            tt_VariantInit(out_Value);
            out_Value->vt = VT_ARRAY | VT_VARIANT;
            out_Value->parray = sa;
            return S_OK;
        }
        if (type == 7 /* REG_MULTI_SZ */) {
            size_t chars = cb / 2;
            const WCHAR *ws = reinterpret_cast<const WCHAR *>(data.data());
            std::vector<VARIANT> strs;
            size_t pos = 0;
            while (pos < chars && ws[pos] != 0) {
                size_t start = pos;
                while (pos < chars && ws[pos] != 0) pos++;
                BSTR bs = tt_SysAllocStringLen(ws + start, (UINT)(pos - start));
                if (!bs) {
                    for (auto &sv : strs) tt_VariantClear(&sv);
                    return E_OUTOFMEMORY;
                }
                VARIANT sv;
                tt_VariantInit(&sv);
                sv.vt = VT_BSTR;
                sv.bstrVal = bs;
                strs.push_back(sv);
                if (pos < chars) pos++;
            }
            SAFEARRAY *sa = make_variant_safearray(strs);
            for (auto &sv : strs) tt_VariantClear(&sv);
            if (!sa) return E_OUTOFMEMORY;
            tt_VariantInit(out_Value);
            out_Value->vt = VT_ARRAY | VT_VARIANT;
            out_Value->parray = sa;
            return S_OK;
        }
        return E_FAIL;
    }
    HRESULT WINAPI RegWrite(BSTR Name, VARIANT *Value, VARIANT *Type) override
    {
        std::u16string nm;
        if (!safe_read_wstr(Name, &nm, false) || nm.empty()) return E_INVALIDARG;
        VARIANT val_v;
        if (deref_variant(Value, &val_v) < 0) return E_INVALIDARG;

        DWORD reg_type = 1; /* REG_SZ */
        bool has_type = false;
        if (Type) {
            if (!tt_mem_readable(Type, sizeof(VARIANT))) return E_INVALIDARG;
            VARIANT tv;
            if (deref_variant(Type, &tv) < 0) return E_INVALIDARG;
            if (tv.vt != VT_EMPTY && tv.vt != VT_ERROR) {
                std::u16string ts;
                if (variant_to_u16(&tv, &ts) < 0) return E_INVALIDARG;
                if (!ts.empty()) {
                    if (ascii_ieq_cstr(ts, "REG_SZ")) reg_type = 1;
                    else if (ascii_ieq_cstr(ts, "REG_EXPAND_SZ")) reg_type = 2;
                    else if (ascii_ieq_cstr(ts, "REG_BINARY")) reg_type = 3;
                    else if (ascii_ieq_cstr(ts, "REG_DWORD")) reg_type = 4;
                    else return E_INVALIDARG;
                    has_type = true;
                }
            }
        }
        if (!has_type && (val_v.vt == VT_I4 || val_v.vt == VT_I2 || val_v.vt == VT_UI4)) {
            reg_type = 4;
        }

        HANDLE hive = nullptr;
        std::u16string subkey, vname_s;
        bool is_key = false;
        if (!parse_wsh_reg_path(nm, &hive, &subkey, &vname_s, &is_key)) return E_INVALIDARG;

        auto rcreate = lookup_fn<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *)>("advapi32", "RegCreateKeyExW");
        auto rset    = lookup_fn<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)>("advapi32", "RegSetValueExW");
        auto rclose  = lookup_fn<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey");
        if (!rcreate || !rset || !rclose) return E_FAIL;

        HANDLE hkey = nullptr;
        LONG err = rcreate(hive, reinterpret_cast<const WCHAR *>(subkey.c_str()), 0, nullptr, 0,
                           0x20006 /* KEY_WRITE */, nullptr, &hkey, nullptr);
        if (err != 0) return (HRESULT)(0x80070000u | (err & 0xFFFFu));

        const WCHAR *vname = is_key ? nullptr : reinterpret_cast<const WCHAR *>(vname_s.c_str());
        if (reg_type == 1 || reg_type == 2) {
            std::u16string s;
            if (variant_to_u16(&val_v, &s) < 0) { rclose(hkey); return E_INVALIDARG; }
            err = rset(hkey, vname, 0, reg_type, reinterpret_cast<const BYTE *>(s.c_str()),
                       (DWORD)((s.size() + 1) * sizeof(WCHAR)));
        } else if (reg_type == 4 || reg_type == 3) {
            LONG iv = 0;
            if (variant_to_i4(&val_v, &iv) < 0) { rclose(hkey); return E_INVALIDARG; }
            DWORD dv = (DWORD)iv;
            err = rset(hkey, vname, 0, reg_type, reinterpret_cast<const BYTE *>(&dv), sizeof(DWORD));
        }
        rclose(hkey);
        return (err == 0) ? S_OK : (HRESULT)(0x80070000u | (err & 0xFFFFu));
    }
    HRESULT WINAPI RegDelete(BSTR Name) override
    {
        std::u16string nm;
        if (!safe_read_wstr(Name, &nm, false) || nm.empty()) return E_INVALIDARG;
        HANDLE hive = nullptr;
        std::u16string subkey, vname_s;
        bool is_key = false;
        if (!parse_wsh_reg_path(nm, &hive, &subkey, &vname_s, &is_key)) return E_INVALIDARG;

        if (is_key) {
            if (subkey.empty()) return E_INVALIDARG;
            auto rdk = lookup_fn<LONG (WINAPI *)(HANDLE, const WCHAR *)>("advapi32", "RegDeleteKeyW");
            if (!rdk) return E_FAIL;
            LONG err = rdk(hive, reinterpret_cast<const WCHAR *>(subkey.c_str()));
            return (err == 0) ? S_OK : (HRESULT)(0x80070000u | (err & 0xFFFFu));
        }
        auto ropen  = lookup_fn<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExW");
        auto rdv    = lookup_fn<LONG (WINAPI *)(HANDLE, const WCHAR *)>("advapi32", "RegDeleteValueW");
        auto rclose = lookup_fn<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey");
        if (!ropen || !rdv || !rclose) return E_FAIL;
        HANDLE hkey = nullptr;
        LONG err = ropen(hive, reinterpret_cast<const WCHAR *>(subkey.c_str()), 0, 0x20006 /* KEY_WRITE */, &hkey);
        if (err != 0) return (HRESULT)(0x80070000u | (err & 0xFFFFu));
        err = rdv(hkey, reinterpret_cast<const WCHAR *>(vname_s.c_str()));
        rclose(hkey);
        return (err == 0) ? S_OK : (HRESULT)(0x80070000u | (err & 0xFFFFu));
    }
    HRESULT WINAPI LogEvent(VARIANT *, BSTR, BSTR, VARIANT_BOOL *out_Success) override
    {
        if (out_Success) {
            if (!tt_mem_writable(out_Success, sizeof(VARIANT_BOOL))) return E_POINTER;
            *out_Success = VARIANT_TRUE;
        }
        return S_OK;
    }
    HRESULT WINAPI AppActivate(VARIANT *, VARIANT *, VARIANT_BOOL *out_Success) override
    {
        if (out_Success) {
            if (!tt_mem_writable(out_Success, sizeof(VARIANT_BOOL))) return E_POINTER;
            *out_Success = VARIANT_FALSE;
        }
        return S_OK;
    }
    HRESULT WINAPI SendKeys(BSTR, VARIANT *) override { return S_OK; }
    HRESULT WINAPI Exec(BSTR Command, IWshExec_ **out_Exec) override
    {
        if (!out_Exec || !tt_mem_writable(out_Exec, sizeof(void *))) return E_POINTER;
        *out_Exec = nullptr;
        std::u16string cmd;
        if (!safe_read_wstr(Command, &cmd, false) || cmd.empty()) return E_INVALIDARG;
        auto *ex = new (std::nothrow) WshExecObj(1, 0, 0);
        if (!ex) return E_OUTOFMEMORY;
        *out_Exec = ex;
        return S_OK;
    }
    HRESULT WINAPI get_CurrentDirectory(BSTR *out_Directory) override
    {
        if (!out_Directory || !tt_mem_writable(out_Directory, sizeof(BSTR))) return E_POINTER;
        *out_Directory = nullptr;
        auto gcd = lookup_fn<DWORD (WINAPI *)(DWORD, WCHAR *)>("kernel32", "GetCurrentDirectoryW");
        if (!gcd) return E_FAIL;
        DWORD need = gcd(0, nullptr);
        if (need == 0) { *out_Directory = tt_SysAllocStringLen(nullptr, 0); return *out_Directory ? S_OK : E_OUTOFMEMORY; }
        for (int attempt = 0; attempt < 4; attempt++) {
            if (need > kMaxGuestStr) return E_OUTOFMEMORY;
            std::vector<WCHAR> buf(need);
            DWORD got = gcd(need, buf.data());
            if (got == 0) { *out_Directory = tt_SysAllocStringLen(nullptr, 0); return *out_Directory ? S_OK : E_OUTOFMEMORY; }
            if (got < buf.size()) {
                *out_Directory = tt_SysAllocStringLen(buf.data(), (UINT)got);
                return *out_Directory ? S_OK : E_OUTOFMEMORY;
            }
            need = got;
        }
        return E_FAIL;
    }
    HRESULT WINAPI put_CurrentDirectory(BSTR out_Directory) override
    {
        std::u16string d;
        if (!safe_read_wstr(out_Directory, &d, false) || d.empty()) return E_INVALIDARG;
        auto scd = lookup_fn<BOOL (WINAPI *)(const WCHAR *)>("kernel32", "SetCurrentDirectoryW");
        return (scd && scd(reinterpret_cast<const WCHAR *>(d.c_str()))) ? S_OK : E_FAIL;
    }
};

class WshNetworkObj final : public IWshNetwork2_ {
    LONG refs_ = 1;
    ProvideClassInfoTearOff pci_{ static_cast<IWshNetwork2_ *>(this), &IID_IWshNetwork2_, "IWshNetwork2" };
    ~WshNetworkObj() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IWshNetwork_ || *riid == IID_IWshNetwork2_) {
            AddRef();
            *out = static_cast<IWshNetwork2_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IProvideClassInfo_) {
            AddRef();
            *out = static_cast<IProvideClassInfo_ *>(&pci_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override
    {
        if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
        *ti = nullptr;
        if (i != 0) return DISP_E_BADINDEX;
        *ti = new (std::nothrow) CoclassTypeInfoObj(IID_IWshNetwork2_, ascii_to_u16("IWshNetwork2"), 4 /* TKIND_DISPATCH */);
        return *ti ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "UserDomain", 0x60020000 }, { "UserName", 0x60020001 }, { "UserProfile", 0x60020002 },
            { "ComputerName", 0x60020003 }, { "Organization", 0x60020004 }, { "Site", 0x60020005 },
            { "MapNetworkDrive", 0x3e8 }, { "RemoveNetworkDrive", 0x3e9 }, { "EnumNetworkDrives", 0x3ea },
            { "AddPrinterConnection", 0x7d0 }, { "RemovePrinterConnection", 0x7d1 },
            { "EnumPrinterConnections", 0x7d2 }, { "SetDefaultPrinter", 0x7d3 },
            { "AddWindowsPrinterConnection", 0x7d4 },
        };
        return lookup_dispids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_UserDomain(BSTR *out_UserDomain) override
    {
        if (!out_UserDomain || !tt_mem_writable(out_UserDomain, sizeof(BSTR))) return E_POINTER;
        *out_UserDomain = nullptr;
        auto gev = lookup_fn<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>("kernel32", "GetEnvironmentVariableW");
        WCHAR buf[256] = {};
        static const WCHAR kDom[] = { 'U','S','E','R','D','O','M','A','I','N',0 };
        DWORD n = gev ? gev(kDom, buf, 256) : 0;
        if (n > 0 && n < 256) {
            *out_UserDomain = tt_SysAllocStringLen(buf, (UINT)n);
            return *out_UserDomain ? S_OK : E_OUTOFMEMORY;
        }
        return get_ComputerName(out_UserDomain);
    }
    HRESULT WINAPI get_UserName(BSTR *out_UserName) override
    {
        if (!out_UserName || !tt_mem_writable(out_UserName, sizeof(BSTR))) return E_POINTER;
        *out_UserName = nullptr;
        auto gun = lookup_fn<BOOL (WINAPI *)(WCHAR *, DWORD *)>("advapi32", "GetUserNameW");
        WCHAR buf[256] = {};
        DWORD sz = 256;
        if (gun && gun(buf, &sz) && sz > 0) {
            *out_UserName = tt_SysAllocString(buf);
            return *out_UserName ? S_OK : E_OUTOFMEMORY;
        }
        *out_UserName = alloc_bstr(u"User");
        return *out_UserName ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_UserProfile(BSTR *out_UserProfile) override
    {
        if (!out_UserProfile || !tt_mem_writable(out_UserProfile, sizeof(BSTR))) return E_POINTER;
        *out_UserProfile = nullptr;
        auto gev = lookup_fn<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>("kernel32", "GetEnvironmentVariableW");
        WCHAR buf[512] = {};
        static const WCHAR kProf[] = { 'U','S','E','R','P','R','O','F','I','L','E',0 };
        DWORD n = gev ? gev(kProf, buf, 512) : 0;
        *out_UserProfile = tt_SysAllocStringLen(buf, (UINT)(n < 512 ? n : 0));
        return *out_UserProfile ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_ComputerName(BSTR *out_ComputerName) override
    {
        if (!out_ComputerName || !tt_mem_writable(out_ComputerName, sizeof(BSTR))) return E_POINTER;
        *out_ComputerName = nullptr;
        auto gcn = lookup_fn<BOOL (WINAPI *)(WCHAR *, DWORD *)>("kernel32", "GetComputerNameW");
        WCHAR buf[256] = {};
        DWORD sz = 256;
        if (gcn && gcn(buf, &sz) && sz > 0) {
            *out_ComputerName = tt_SysAllocStringLen(buf, (UINT)sz);
            return *out_ComputerName ? S_OK : E_OUTOFMEMORY;
        }
        std::string cn = tt_fp::computer_name();
        *out_ComputerName = !cn.empty() ? alloc_bstr_utf8(cn) : alloc_bstr(u"DESKTOP-PC");
        return *out_ComputerName ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_Organization(BSTR *out_Organization) override
    {
        if (!out_Organization || !tt_mem_writable(out_Organization, sizeof(BSTR))) return E_POINTER;
        *out_Organization = tt_SysAllocStringLen(nullptr, 0);
        return S_OK;
    }
    HRESULT WINAPI get_Site(BSTR *out_Site) override
    {
        if (!out_Site || !tt_mem_writable(out_Site, sizeof(BSTR))) return E_POINTER;
        *out_Site = tt_SysAllocStringLen(nullptr, 0);
        return S_OK;
    }
    HRESULT WINAPI MapNetworkDrive(BSTR, BSTR, VARIANT *, VARIANT *, VARIANT *) override { return E_NOTIMPL; }
    HRESULT WINAPI RemoveNetworkDrive(BSTR, VARIANT *, VARIANT *) override { return E_NOTIMPL; }
    HRESULT WINAPI EnumNetworkDrives(IWshCollection_ **out_Enum) override
    {
        if (!out_Enum || !tt_mem_writable(out_Enum, sizeof(void *))) return E_POINTER;
        auto *col = new (std::nothrow) WshCollectionObj(false);
        if (!col) { *out_Enum = nullptr; return E_OUTOFMEMORY; }
        *out_Enum = col;
        return S_OK;
    }
    HRESULT WINAPI AddPrinterConnection(BSTR, BSTR, VARIANT *, VARIANT *, VARIANT *) override { return E_NOTIMPL; }
    HRESULT WINAPI RemovePrinterConnection(BSTR, VARIANT *, VARIANT *) override { return E_NOTIMPL; }
    HRESULT WINAPI EnumPrinterConnections(IWshCollection_ **out_Enum) override
    {
        if (!out_Enum || !tt_mem_writable(out_Enum, sizeof(void *))) return E_POINTER;
        auto *col = new (std::nothrow) WshCollectionObj(false);
        if (!col) { *out_Enum = nullptr; return E_OUTOFMEMORY; }
        *out_Enum = col;
        return S_OK;
    }
    HRESULT WINAPI SetDefaultPrinter(BSTR) override { return E_NOTIMPL; }
    HRESULT WINAPI AddWindowsPrinterConnection(BSTR, BSTR, BSTR) override { return E_NOTIMPL; }
};

/* ================================================================== 3. vbscript (7) & jscript (3) */

struct IRegExp_ : IDispatch {
    virtual HRESULT WINAPI get_Pattern(BSTR *pPattern) = 0;
    virtual HRESULT WINAPI put_Pattern(BSTR pPattern) = 0;
    virtual HRESULT WINAPI get_IgnoreCase(VARIANT_BOOL *pIgnoreCase) = 0;
    virtual HRESULT WINAPI put_IgnoreCase(VARIANT_BOOL pIgnoreCase) = 0;
    virtual HRESULT WINAPI get_Global(VARIANT_BOOL *pGlobal) = 0;
    virtual HRESULT WINAPI put_Global(VARIANT_BOOL pGlobal) = 0;
    virtual HRESULT WINAPI Execute(BSTR sourceString, IDispatch **ppMatches) = 0;
    virtual HRESULT WINAPI Test(BSTR sourceString, VARIANT_BOOL *pMatch) = 0;
    virtual HRESULT WINAPI Replace(BSTR sourceString, BSTR replaceString, BSTR *pDestString) = 0;
};

struct IRegExp2_ : IDispatch {
    virtual HRESULT WINAPI get_Pattern(BSTR *pPattern) = 0;
    virtual HRESULT WINAPI put_Pattern(BSTR pPattern) = 0;
    virtual HRESULT WINAPI get_IgnoreCase(VARIANT_BOOL *pIgnoreCase) = 0;
    virtual HRESULT WINAPI put_IgnoreCase(VARIANT_BOOL pIgnoreCase) = 0;
    virtual HRESULT WINAPI get_Global(VARIANT_BOOL *pGlobal) = 0;
    virtual HRESULT WINAPI put_Global(VARIANT_BOOL pGlobal) = 0;
    virtual HRESULT WINAPI get_Multiline(VARIANT_BOOL *pMultiline) = 0;
    virtual HRESULT WINAPI put_Multiline(VARIANT_BOOL pMultiline) = 0;
    virtual HRESULT WINAPI Execute(BSTR sourceString, IDispatch **ppMatches) = 0;
    virtual HRESULT WINAPI Test(BSTR sourceString, VARIANT_BOOL *pMatch) = 0;
    virtual HRESULT WINAPI Replace(BSTR sourceString, VARIANT replaceVar, BSTR *pDestString) = 0;
};

struct IMatch2_ : IDispatch {
    virtual HRESULT WINAPI get_Value(BSTR *pValue) = 0;
    virtual HRESULT WINAPI get_FirstIndex(LONG *pFirstIndex) = 0;
    virtual HRESULT WINAPI get_Length(LONG *pLength) = 0;
    virtual HRESULT WINAPI get_SubMatches(IDispatch **ppSubMatches) = 0;
};

struct IMatchCollection2_ : IDispatch {
    virtual HRESULT WINAPI get_Item(LONG index, IDispatch **ppMatch) = 0;
    virtual HRESULT WINAPI get_Count(LONG *pCount) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **ppEnum) = 0;
};

struct ISubMatches_ : IDispatch {
    virtual HRESULT WINAPI get_Item(LONG index, VARIANT *pSubMatch) = 0;
    virtual HRESULT WINAPI get_Count(LONG *pCount) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **ppEnum) = 0;
};

struct SubMatchItem {
    bool matched = false;
    std::u16string value;
};

struct MatchRecord {
    std::u16string value;
    LONG first_index = 0;
    LONG length = 0;
    std::vector<SubMatchItem> submatches;
};

class SubMatchesObj final : public ISubMatches_ {
    LONG refs_ = 1;
    std::vector<SubMatchItem> subs_;
    ~SubMatchesObj() = default;
public:
    SubMatchesObj() = default;
    explicit SubMatchesObj(std::vector<SubMatchItem> subs) : subs_(std::move(subs)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_ISubMatches_) {
            AddRef();
            *out = static_cast<ISubMatches_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = { { "Item", 0 }, { "Count", 1 }, { "_NewEnum", -4 } };
        return lookup_dispids(kNames, 3, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Item(LONG index, VARIANT *pSubMatch) override
    {
        if (!pSubMatch || !tt_mem_writable(pSubMatch, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pSubMatch);
        if (index < 0 || (size_t)index >= subs_.size()) return E_INVALIDARG;
        if (subs_[(size_t)index].matched) {
            BSTR b = alloc_bstr(subs_[(size_t)index].value);
            if (!b) return E_OUTOFMEMORY;
            pSubMatch->vt = VT_BSTR;
            pSubMatch->bstrVal = b;
        }
        return S_OK;
    }
    HRESULT WINAPI get_Count(LONG *pCount) override
    {
        if (!pCount || !tt_mem_writable(pCount, sizeof(LONG))) return E_POINTER;
        *pCount = (LONG)subs_.size();
        return S_OK;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        std::vector<VARIANT> vars;
        for (const auto &sm : subs_) {
            VARIANT v;
            tt_VariantInit(&v);
            if (sm.matched) { v.vt = VT_BSTR; v.bstrVal = alloc_bstr(sm.value); }
            vars.push_back(v);
        }
        VariantEnum *en = new (std::nothrow) VariantEnum(std::move(vars));
        if (!en) {
            for (VARIANT &x : vars) tt_VariantClear(&x);
            *ppEnum = nullptr;
            return E_OUTOFMEMORY;
        }
        *ppEnum = en;
        return S_OK;
    }
};

class MatchObj final : public IMatch2_ {
    LONG refs_ = 1;
    MatchRecord rec_;
    ~MatchObj() = default;
public:
    MatchObj() = default;
    explicit MatchObj(MatchRecord rec) : rec_(std::move(rec)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        /* IMatch is an exact vtable prefix of IMatch2 (Value, FirstIndex, Length) */
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IMatch_ || *riid == IID_IMatch2_) {
            AddRef();
            *out = static_cast<IMatch2_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Value", 0 }, { "FirstIndex", 10001 }, { "Length", 10002 }, { "SubMatches", 10003 },
        };
        return lookup_dispids(kNames, 4, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Value(BSTR *pValue) override
    {
        if (!pValue || !tt_mem_writable(pValue, sizeof(BSTR))) return E_POINTER;
        *pValue = alloc_bstr(rec_.value);
        return *pValue ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_FirstIndex(LONG *pFirstIndex) override
    {
        if (!pFirstIndex || !tt_mem_writable(pFirstIndex, sizeof(LONG))) return E_POINTER;
        *pFirstIndex = rec_.first_index;
        return S_OK;
    }
    HRESULT WINAPI get_Length(LONG *pLength) override
    {
        if (!pLength || !tt_mem_writable(pLength, sizeof(LONG))) return E_POINTER;
        *pLength = rec_.length;
        return S_OK;
    }
    HRESULT WINAPI get_SubMatches(IDispatch **ppSubMatches) override
    {
        if (!ppSubMatches || !tt_mem_writable(ppSubMatches, sizeof(void *))) return E_POINTER;
        auto *sm = new (std::nothrow) SubMatchesObj(rec_.submatches);
        if (!sm) { *ppSubMatches = nullptr; return E_OUTOFMEMORY; }
        *ppSubMatches = sm;
        return S_OK;
    }
};

class MatchCollectionObj final : public IMatchCollection2_ {
    LONG refs_ = 1;
    std::vector<MatchRecord> matches_;
    ~MatchCollectionObj() = default;
public:
    MatchCollectionObj() = default;
    explicit MatchCollectionObj(std::vector<MatchRecord> m) : matches_(std::move(m)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        /* IMatchCollection and IMatchCollection2 have identical vtables */
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IMatchCollection_ || *riid == IID_IMatchCollection2_) {
            AddRef();
            *out = static_cast<IMatchCollection2_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = { { "Item", 0 }, { "Count", 1 }, { "_NewEnum", -4 } };
        return lookup_dispids(kNames, 3, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Item(LONG index, IDispatch **ppMatch) override
    {
        if (!ppMatch || !tt_mem_writable(ppMatch, sizeof(void *))) return E_POINTER;
        *ppMatch = nullptr;
        if (index < 0 || (size_t)index >= matches_.size()) return E_INVALIDARG;
        auto *mo = new (std::nothrow) MatchObj(matches_[(size_t)index]);
        if (!mo) return E_OUTOFMEMORY;
        *ppMatch = mo;
        return S_OK;
    }
    HRESULT WINAPI get_Count(LONG *pCount) override
    {
        if (!pCount || !tt_mem_writable(pCount, sizeof(LONG))) return E_POINTER;
        *pCount = (LONG)matches_.size();
        return S_OK;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        std::vector<VARIANT> vars;
        for (const auto &m : matches_) {
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = new (std::nothrow) MatchObj(m);
            if (!v.pdispVal) {
                for (VARIANT &x : vars) tt_VariantClear(&x);
                *ppEnum = nullptr;
                return E_OUTOFMEMORY;
            }
            vars.push_back(v);
        }
        VariantEnum *en = new (std::nothrow) VariantEnum(std::move(vars));
        if (!en) {
            for (VARIANT &x : vars) tt_VariantClear(&x);
            *ppEnum = nullptr;
            return E_OUTOFMEMORY;
        }
        *ppEnum = en;
        return S_OK;
    }
};

/* Translate common JS/VBScript regex shorthands to POSIX ERE safely without throwing */
static std::string js_regex_to_posix_ere(const std::string &pat)
{
    std::string out;
    out.reserve(pat.size() + 32);
    bool in_class = false;
    for (size_t i = 0; i < pat.size(); i++) {
        char c = pat[i];
        if (c == '\\' && i + 1 < pat.size()) {
            char n = pat[++i];
            if (in_class) {
                switch (n) {
                case 'd': out.append("0-9"); break;
                case 'w': out.append("A-Za-z0-9_"); break;
                case 's': out.append(" \t\r\n\f\v"); break;
                case 't': out.push_back('\t'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                default:  out.push_back(n); break;
                }
            } else {
                switch (n) {
                case 'd': out.append("[0-9]"); break;
                case 'D': out.append("[^0-9]"); break;
                case 'w': out.append("[A-Za-z0-9_]"); break;
                case 'W': out.append("[^A-Za-z0-9_]"); break;
                case 's': out.append("[ \t\r\n\f\v]"); break;
                case 'S': out.append("[^ \t\r\n\f\v]"); break;
                case 't': out.push_back('\t'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                default:  out.push_back('\\'); out.push_back(n); break;
                }
            }
            continue;
        }
        if (c == '[' && !in_class) { in_class = true; out.push_back(c); continue; }
        if (c == ']' && in_class)  { in_class = false; out.push_back(c); continue; }
        if (!in_class && c == '(' && i + 2 < pat.size() && pat[i + 1] == '?' && pat[i + 2] == ':') {
            out.push_back('(');
            i += 2;
            continue;
        }
        out.push_back(c);
        /* Strip non-greedy '?' after '*', '+', '?' */
        if (!in_class && (c == '*' || c == '+' || c == '?') && i + 1 < pat.size() && pat[i + 1] == '?') {
            i++;
        }
    }
    return out;
}

static size_t utf8_to_u16_len(const char *s, size_t nbytes)
{
    size_t u16 = 0;
    size_t i = 0;
    while (i < nbytes) {
        unsigned char b = (unsigned char)s[i];
        if (b < 0x80) { i += 1; u16 += 1; }
        else if ((b & 0xE0) == 0xC0) { i += 2; u16 += 1; }
        else if ((b & 0xF0) == 0xE0) { i += 3; u16 += 1; }
        else if ((b & 0xF8) == 0xF0) { i += 4; u16 += 2; }
        else { i += 1; u16 += 1; }
    }
    return u16;
}

class RegExpObj final : public IRegExp2_ {
    class RegExp1TearOff final : public IRegExp_ {
        RegExpObj *parent_;
    public:
        explicit RegExp1TearOff(RegExpObj *p) : parent_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return parent_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return parent_->AddRef(); }
        ULONG WINAPI Release() override { return parent_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return parent_->GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return parent_->GetTypeInfo(i, l, ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **nm, UINT n, LCID l, DISPID *ids) override { return parent_->GetIDsOfNames(g, nm, n, l, ids); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &g, LCID l, WORD f, DISPPARAMS *p, VARIANT *r, EXCEPINFO *e, UINT *a) override { return parent_->Invoke(id, g, l, f, p, r, e, a); }
        HRESULT WINAPI get_Pattern(BSTR *p) override { return parent_->get_Pattern(p); }
        HRESULT WINAPI put_Pattern(BSTR p) override { return parent_->put_Pattern(p); }
        HRESULT WINAPI get_IgnoreCase(VARIANT_BOOL *v) override { return parent_->get_IgnoreCase(v); }
        HRESULT WINAPI put_IgnoreCase(VARIANT_BOOL v) override { return parent_->put_IgnoreCase(v); }
        HRESULT WINAPI get_Global(VARIANT_BOOL *v) override { return parent_->get_Global(v); }
        HRESULT WINAPI put_Global(VARIANT_BOOL v) override { return parent_->put_Global(v); }
        HRESULT WINAPI Execute(BSTR s, IDispatch **m) override { return parent_->Execute(s, m); }
        HRESULT WINAPI Test(BSTR s, VARIANT_BOOL *m) override { return parent_->Test(s, m); }
        HRESULT WINAPI Replace(BSTR s, BSTR r, BSTR *d) override
        {
            VARIANT rv;
            tt_VariantInit(&rv);
            rv.vt = VT_BSTR;
            rv.bstrVal = r;
            return parent_->Replace(s, rv, d);
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string pattern_;
    bool ignore_case_ = false;
    bool global_ = false;
    bool multiline_ = false;
    RegExp1TearOff v1_{ this };

    ~RegExpObj() { pthread_mutex_destroy(&mu_); }

    HRESULT run_matches(const std::u16string &src_u16, std::vector<MatchRecord> *out_matches,
                        std::vector<std::pair<size_t, size_t>> *out_byte_spans, std::string *out_src_utf8)
    {
        std::u16string pat_u16;
        bool ic = false, gl = false, ml = false;
        pthread_mutex_lock(&mu_);
        pat_u16 = pattern_; ic = ignore_case_; gl = global_; ml = multiline_;
        pthread_mutex_unlock(&mu_);

        if (pat_u16.size() > 4096 || src_u16.size() > (1u << 20)) return E_INVALIDARG;

        std::string src = u16_to_utf8(src_u16);
        if (out_src_utf8) *out_src_utf8 = src;
        std::string ere = js_regex_to_posix_ere(u16_to_utf8(pat_u16));

        regex_t re;
        int cflags = REG_EXTENDED | (ic ? REG_ICASE : 0) | (ml ? REG_NEWLINE : 0);
        if (regcomp(&re, ere.c_str(), cflags) != 0) return (HRESULT)0x800A1399; /* JS/VBS invalid regex */

        size_t nsub = re.re_nsub;
        if (nsub > 32) nsub = 32;
        std::vector<regmatch_t> pmatch(nsub + 1);

        size_t off = 0;
        int eflags = 0;
        size_t iter = 0;
        const size_t kMaxMatches = 65536;
        while (off <= src.size() && iter < kMaxMatches) {
            int rc = regexec(&re, src.c_str() + off, pmatch.size(), pmatch.data(), eflags);
            if (rc != 0) break;
            if (pmatch[0].rm_so < 0 || pmatch[0].rm_eo < pmatch[0].rm_so) break;
            size_t m_start = off + (size_t)pmatch[0].rm_so;
            size_t m_end   = off + (size_t)pmatch[0].rm_eo;

            MatchRecord rec;
            rec.value = utf8_to_u16(src.substr(m_start, m_end - m_start));
            rec.first_index = (LONG)utf8_to_u16_len(src.data(), m_start);
            rec.length = (LONG)rec.value.size();
            for (size_t g = 1; g <= nsub; g++) {
                SubMatchItem sm;
                if (pmatch[g].rm_so >= 0 && pmatch[g].rm_eo >= pmatch[g].rm_so) {
                    sm.matched = true;
                    size_t gs = off + (size_t)pmatch[g].rm_so;
                    size_t ge = off + (size_t)pmatch[g].rm_eo;
                    sm.value = utf8_to_u16(src.substr(gs, ge - gs));
                }
                rec.submatches.push_back(std::move(sm));
            }
            out_matches->push_back(std::move(rec));
            if (out_byte_spans) out_byte_spans->push_back({ m_start, m_end });
            iter++;

            if (!gl) break;
            if (m_end > off) {
                off = m_end;
            } else {
                if (off >= src.size()) break;
                unsigned char b = (unsigned char)src[off];
                size_t step = (b < 0x80) ? 1 : ((b & 0xE0) == 0xC0 ? 2 : ((b & 0xF0) == 0xE0 ? 3 : 4));
                off = (off + step <= src.size()) ? (off + step) : src.size();
            }
            eflags = REG_NOTBOL;
        }
        regfree(&re);
        return S_OK;
    }

public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IRegExp2_) {
            AddRef();
            *out = static_cast<IRegExp2_ *>(this);
            return S_OK;
        }
        if (*riid == IID_IRegExp_) {
            AddRef();
            *out = static_cast<IRegExp_ *>(&v1_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Pattern", 10001 }, { "IgnoreCase", 10002 }, { "Global", 10003 },
            { "Execute", 10004 }, { "Test", 10005 }, { "Replace", 10006 }, { "Multiline", 10007 },
        };
        return lookup_dispids(kNames, 7, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Pattern(BSTR *pPattern) override
    {
        if (!pPattern || !tt_mem_writable(pPattern, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string p = pattern_; pthread_mutex_unlock(&mu_);
        *pPattern = alloc_bstr(p);
        return *pPattern ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_Pattern(BSTR pPattern) override
    {
        std::u16string p;
        if (!safe_read_wstr(pPattern, &p, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); pattern_ = std::move(p); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_IgnoreCase(VARIANT_BOOL *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_); *v = ignore_case_ ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_IgnoreCase(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&mu_); ignore_case_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Global(VARIANT_BOOL *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_); *v = global_ ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_Global(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&mu_); global_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Multiline(VARIANT_BOOL *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_); *v = multiline_ ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_Multiline(VARIANT_BOOL v) override
    {
        pthread_mutex_lock(&mu_); multiline_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Execute(BSTR sourceString, IDispatch **ppMatches) override
    {
        if (!ppMatches || !tt_mem_writable(ppMatches, sizeof(void *))) return E_POINTER;
        *ppMatches = nullptr;
        std::u16string src;
        if (!safe_read_wstr(sourceString, &src, true)) return E_INVALIDARG;
        std::vector<MatchRecord> matches;
        HRESULT hr = run_matches(src, &matches, nullptr, nullptr);
        if (hr < 0) return hr;
        auto *mc = new (std::nothrow) MatchCollectionObj(std::move(matches));
        if (!mc) return E_OUTOFMEMORY;
        *ppMatches = mc;
        return S_OK;
    }
    HRESULT WINAPI Test(BSTR sourceString, VARIANT_BOOL *pMatch) override
    {
        if (!pMatch || !tt_mem_writable(pMatch, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pMatch = VARIANT_FALSE;
        std::u16string src;
        if (!safe_read_wstr(sourceString, &src, true)) return E_INVALIDARG;
        std::vector<MatchRecord> matches;
        HRESULT hr = run_matches(src, &matches, nullptr, nullptr);
        if (hr < 0) return hr;
        *pMatch = matches.empty() ? VARIANT_FALSE : VARIANT_TRUE;
        return S_OK;
    }
    HRESULT WINAPI Replace(BSTR sourceString, VARIANT replaceVar, BSTR *pDestString) override
    {
        if (!pDestString || !tt_mem_writable(pDestString, sizeof(BSTR))) return E_POINTER;
        *pDestString = nullptr;
        std::u16string src, repl;
        if (!safe_read_wstr(sourceString, &src, true)) return E_INVALIDARG;
        HRESULT hr = variant_to_u16(&replaceVar, &repl);
        if (hr < 0) return hr;
        std::vector<MatchRecord> matches;
        std::vector<std::pair<size_t, size_t>> spans;
        std::string src_utf8;
        hr = run_matches(src, &matches, &spans, &src_utf8);
        if (hr < 0) return hr;
        if (matches.empty()) {
            *pDestString = alloc_bstr(src);
            return *pDestString ? S_OK : E_OUTOFMEMORY;
        }
        std::string repl_utf8 = u16_to_utf8(repl);
        std::string out;
        auto append_capped = [&](const char *data, size_t n) -> bool {
            if (n > kMaxReplaceOut - out.size()) return false;
            out.append(data, n);
            return true;
        };
        auto push_capped = [&](char ch) -> bool {
            if (out.size() >= kMaxReplaceOut) return false;
            out.push_back(ch);
            return true;
        };
        size_t last = 0;
        for (size_t i = 0; i < matches.size(); i++) {
            size_t ms = spans[i].first, me = spans[i].second;
            if (!append_capped(src_utf8.data() + last, ms - last)) return E_OUTOFMEMORY;
            for (size_t j = 0; j < repl_utf8.size(); j++) {
                if (repl_utf8[j] == '$' && j + 1 < repl_utf8.size()) {
                    char n = repl_utf8[++j];
                    if (n == '$') { if (!push_capped('$')) return E_OUTOFMEMORY; }
                    else if (n == '&') { if (!append_capped(src_utf8.data() + ms, me - ms)) return E_OUTOFMEMORY; }
                    else if (n == '`') { if (!append_capped(src_utf8.data(), ms)) return E_OUTOFMEMORY; }
                    else if (n == '\'') { if (!append_capped(src_utf8.data() + me, src_utf8.size() - me)) return E_OUTOFMEMORY; }
                    else if (n >= '1' && n <= '9') {
                        size_t gi = (size_t)(n - '1');
                        if (gi < matches[i].submatches.size() && matches[i].submatches[gi].matched) {
                            std::string gv = u16_to_utf8(matches[i].submatches[gi].value);
                            if (!append_capped(gv.data(), gv.size())) return E_OUTOFMEMORY;
                        }
                    } else {
                        if (!push_capped('$') || !push_capped(n)) return E_OUTOFMEMORY;
                    }
                } else {
                    if (!push_capped(repl_utf8[j])) return E_OUTOFMEMORY;
                }
            }
            last = me;
        }
        if (!append_capped(src_utf8.data() + last, src_utf8.size() - last)) return E_OUTOFMEMORY;
        *pDestString = alloc_bstr_utf8(out);
        return *pDestString ? S_OK : E_OUTOFMEMORY;
    }
};

/* --- Simple non-throwing expression evaluator for VBScript / JScript / ScriptControl --- */

static bool eval_simple_expr(const std::u16string &expr_u16, VARIANT *out)
{
    std::string s = u16_to_utf8(expr_u16);
    size_t a = 0, b = s.size();
    while (a < b && isspace((unsigned char)s[a])) a++;
    while (b > a && isspace((unsigned char)s[b - 1])) b--;
    if (a == b) return false;
    std::string t = s.substr(a, b - a);
    tt_VariantInit(out);
    if (!strcasecmp(t.c_str(), "true"))  { out->vt = VT_BOOL; out->boolVal = VARIANT_TRUE; return true; }
    if (!strcasecmp(t.c_str(), "false")) { out->vt = VT_BOOL; out->boolVal = VARIANT_FALSE; return true; }
    if (t.size() >= 2 && ((t.front() == '"' && t.back() == '"') || (t.front() == '\'' && t.back() == '\''))) {
        out->vt = VT_BSTR;
        out->bstrVal = alloc_bstr_utf8(t.substr(1, t.size() - 2));
        return true;
    }
    /* Simple integer binary op: lhs (+|-|*|/) rhs or single integer */
    const char *p = t.c_str();
    char *end1 = nullptr;
    int64_t v1 = strtoll(p, &end1, 10);
    if (end1 != p) {
        while (*end1 && isspace((unsigned char)*end1)) end1++;
        if (*end1 == 0) {
            if (v1 >= INT32_MIN && v1 <= INT32_MAX) { out->vt = VT_I4; out->lVal = (LONG)v1; }
            else { out->vt = VT_R8; out->dblVal = (double)v1; }
            return true;
        }
        char op = *end1++;
        while (*end1 && isspace((unsigned char)*end1)) end1++;
        char *end2 = nullptr;
        int64_t v2 = strtoll(end1, &end2, 10);
        if (end2 != end1) {
            while (*end2 && isspace((unsigned char)*end2)) end2++;
            if (*end2 == 0) {
                int64_t r = 0;
                if (op == '+') { if (__builtin_add_overflow(v1, v2, &r)) return false; }
                else if (op == '-') { if (__builtin_sub_overflow(v1, v2, &r)) return false; }
                else if (op == '*') { if (__builtin_mul_overflow(v1, v2, &r)) return false; }
                else if (op == '/') {
                    if (v2 == 0 || (v1 == INT64_MIN && v2 == -1)) return false;
                    r = v1 / v2;
                } else return false;
                if (r >= INT32_MIN && r <= INT32_MAX) { out->vt = VT_I4; out->lVal = (LONG)r; }
                else { out->vt = VT_R8; out->dblVal = (double)r; }
                return true;
            }
        }
    }
    return false;
}

/* --- ActiveScript interfaces (VBScript / JScript) --- */

struct IActiveScriptSite_ : IUnknown {
    virtual HRESULT WINAPI GetLCID(LCID *plcid) = 0;
    virtual HRESULT WINAPI GetItemInfo(const WCHAR *pstrName, DWORD dwReturnMask, IUnknown **ppiunkItem, ITypeInfo **ppti) = 0;
    virtual HRESULT WINAPI GetDocVersionString(BSTR *pbstrVersion) = 0;
    virtual HRESULT WINAPI OnScriptTerminate(const VARIANT *pvarResult, const EXCEPINFO *pexcepinfo) = 0;
    virtual HRESULT WINAPI OnStateChange(LONG ssScriptState) = 0;
    virtual HRESULT WINAPI OnScriptError(IUnknown *pscripterror) = 0;
    virtual HRESULT WINAPI OnEnterScript() = 0;
    virtual HRESULT WINAPI OnLeaveScript() = 0;
};

struct IActiveScript_ : IUnknown {
    virtual HRESULT WINAPI SetScriptSite(IActiveScriptSite_ *pass) = 0;
    virtual HRESULT WINAPI GetScriptSite(const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI SetScriptState(LONG ss) = 0;
    virtual HRESULT WINAPI GetScriptState(LONG *pssState) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI AddNamedItem(const WCHAR *pstrName, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI AddTypeLib(const GUID &rguidTypeLib, DWORD dwMajor, DWORD dwMinor, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetScriptDispatch(const WCHAR *pstrItemName, IDispatch **ppdisp) = 0;
    virtual HRESULT WINAPI GetCurrentScriptThreadID(DWORD *pstidThread) = 0;
    virtual HRESULT WINAPI GetScriptThreadID(DWORD dwWin32ThreadId, DWORD *pstidThread) = 0;
    virtual HRESULT WINAPI GetScriptThreadState(DWORD stidThread, LONG *pstsState) = 0;
    virtual HRESULT WINAPI InterruptScriptThread(DWORD stidThread, const EXCEPINFO *pexcepinfo, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI Clone(IActiveScript_ **ppscript) = 0;
};

struct IActiveScriptParse_ : IUnknown {
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI AddScriptlet(const WCHAR *pstrDefaultName, const WCHAR *pstrCode, const WCHAR *pstrItemName,
                                        const WCHAR *pstrSubItemName, const WCHAR *pstrEventName, const WCHAR *pstrDelimiter,
                                        DWORD_PTR dwSourceContextCookie, ULONG ulStartingLineNumber, DWORD dwFlags,
                                        BSTR *pbstrName, EXCEPINFO *pexcepinfo) = 0;
    virtual HRESULT WINAPI ParseScriptText(const WCHAR *pstrCode, const WCHAR *pstrItemName, IUnknown *punkContext,
                                           const WCHAR *pstrDelimiter, DWORD_PTR dwSourceContextCookie,
                                           ULONG ulStartingLineNumber, DWORD dwFlags, VARIANT *pvarResult,
                                           EXCEPINFO *pexcepinfo) = 0;
};

struct IActiveScriptParseProcedure2_ : IUnknown {
    virtual HRESULT WINAPI ParseProcedureText(const WCHAR *pstrCode, const WCHAR *pstrFormalParams,
                                              const WCHAR *pstrProcedureName, const WCHAR *pstrItemName,
                                              IUnknown *punkContext, const WCHAR *pstrDelimiter,
                                              DWORD_PTR dwSourceContextCookie, ULONG ulStartingLineNumber,
                                              DWORD dwFlags, IDispatch **ppdisp) = 0;
};

struct IActiveScriptProperty_ : IUnknown {
    virtual HRESULT WINAPI GetProperty(DWORD dwProperty, VARIANT *pvarIndex, VARIANT *pvarValue) = 0;
    virtual HRESULT WINAPI SetProperty(DWORD dwProperty, VARIANT *pvarIndex, VARIANT *pvarValue) = 0;
};

struct IActiveScriptGC_ : IUnknown {
    virtual HRESULT WINAPI CollectGarbage(LONG gctype) = 0;
};

struct IServiceProvider_ : IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) = 0;
};

struct IActiveScriptSiteWindow_ : IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL fEnable) = 0;
};
TT_GUID(IID_IActiveScriptSiteWindow_, 0xD10F6761, 0x83E9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);

struct IDispatchEx_ : IDispatch {
    virtual HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) = 0;
    virtual HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                                    VARIANT *pvarRes, EXCEPINFO *pei, IServiceProvider_ *pspCaller) = 0;
    virtual HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) = 0;
    virtual HRESULT WINAPI DeleteMemberByDispID(DISPID id) = 0;
    virtual HRESULT WINAPI GetMemberProperties(DISPID id, DWORD grfdexFetch, DWORD *pgrfdex) = 0;
    virtual HRESULT WINAPI GetMemberName(DISPID id, BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI GetNextDispID(DWORD grfdex, DISPID id, DISPID *pid) = 0;
    virtual HRESULT WINAPI GetNameSpaceParent(IUnknown **ppunk) = 0;
};

struct IVariantChangeType_ : IUnknown {
    virtual HRESULT WINAPI ChangeType(VARIANT *pvarDst, VARIANT *pvarSrc, LCID lcid, VARTYPE vtNew) = 0;
};

struct IActiveScriptError_ : IUnknown {
    virtual HRESULT WINAPI GetExceptionInfo(EXCEPINFO *pexcepinfo) = 0;
    virtual HRESULT WINAPI GetSourcePosition(DWORD *pdwSourceContext, ULONG *pulLineNumber, LONG *plCharacterPosition) = 0;
    virtual HRESULT WINAPI GetSourceLineText(BSTR *pbstrSourceLine) = 0;
};

static constexpr HRESULT DISP_E_BADINDEX_        = (HRESULT)0x8002000B;
static constexpr HRESULT DISP_E_EXCEPTION_       = (HRESULT)0x80020009;
static constexpr HRESULT TYPE_E_AMBIGUOUSNAME_   = (HRESULT)0x8002802C;
static constexpr HRESULT TYPE_E_BADMODULEKIND_   = (HRESULT)0x800288BD;
static constexpr HRESULT TYPE_E_TYPEMISMATCH_    = (HRESULT)0x80028CA0;
static constexpr HRESULT SCRIPT_E_RECORDED_      = (HRESULT)0x86664004;
TT_GUID(IID_NULL_, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
TT_GUID(IID_TT_ScriptDispatchInternal_, 0x7A441A02, 0x9931, 0x4410, 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x89);
static inline bool SUCCEEDED(HRESULT hr) { return hr >= 0; }
static inline bool FAILED(HRESULT hr) { return hr < 0; }
static inline bool double_fits_i4(double v)
{
    return v >= (double)INT32_MIN && v <= (double)INT32_MAX && v == (double)(LONG)v;
}
static thread_local int g_script_call_depth = 0;
struct ScriptDepthGuard {
    bool ok;
    ScriptDepthGuard() : ok(g_script_call_depth < 64) { if (ok) g_script_call_depth++; }
    ~ScriptDepthGuard() { if (ok) g_script_call_depth--; }
};
struct ScriptEnterGuard {
    IActiveScriptSite_ *site;
    explicit ScriptEnterGuard(IActiveScriptSite_ *s) : site(s) {
        if (site) site->OnEnterScript();
    }
    ~ScriptEnterGuard() {
        if (site) site->OnLeaveScript();
    }
};

static inline std::u16string script_ascii_lower(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) {
        if (c >= 'A' && c <= 'Z') c = (char16_t)(c - 'A' + 'a');
    }
    return r;
}

static inline bool script_ieq(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char16_t)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char16_t)(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

class ActiveScriptErrorObj final : public IActiveScriptError_ {
    LONG refs_ = 1;
    std::u16string source_;
    std::u16string desc_;
    std::u16string help_file_;
    std::u16string src_line_;
    DWORD help_ctx_ = 0;
    HRESULT scode_ = E_FAIL;
    ULONG line_ = 0;
    LONG col_ = 0;
    bool has_source_ = false;
    bool has_desc_ = false;
    ~ActiveScriptErrorObj() = default;
public:
    ActiveScriptErrorObj(HRESULT scode, const std::u16string &src, bool has_src,
                         const std::u16string &desc, bool has_desc,
                         const std::u16string &help_file = {}, DWORD help_ctx = 0,
                         const std::u16string &src_line = {}, ULONG line = 0, LONG col = 0)
        : source_(src), desc_(desc), help_file_(help_file), src_line_(src_line),
          help_ctx_(help_ctx), scode_(scode), line_(line), col_(col),
          has_source_(has_src), has_desc_(has_desc) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_IActiveScriptError_) {
            AddRef();
            *out = static_cast<IActiveScriptError_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI GetExceptionInfo(EXCEPINFO *pexcepinfo) override
    {
        if (!pexcepinfo || !tt_mem_writable(pexcepinfo, sizeof(EXCEPINFO))) return E_POINTER;
        memset(pexcepinfo, 0, sizeof(EXCEPINFO));
        if (has_source_) pexcepinfo->bstrSource = alloc_bstr(source_);
        if (has_desc_) pexcepinfo->bstrDescription = alloc_bstr(desc_);
        if (!help_file_.empty()) pexcepinfo->bstrHelpFile = alloc_bstr(help_file_);
        pexcepinfo->dwHelpContext = help_ctx_;
        pexcepinfo->scode = scode_;
        return S_OK;
    }
    HRESULT WINAPI GetSourcePosition(DWORD *pdwSourceContext, ULONG *pulLineNumber, LONG *plCharacterPosition) override
    {
        if (pdwSourceContext && tt_mem_writable(pdwSourceContext, sizeof(DWORD))) *pdwSourceContext = 0;
        if (pulLineNumber && tt_mem_writable(pulLineNumber, sizeof(ULONG))) *pulLineNumber = line_;
        if (plCharacterPosition && tt_mem_writable(plCharacterPosition, sizeof(LONG))) *plCharacterPosition = col_;
        return S_OK;
    }
    HRESULT WINAPI GetSourceLineText(BSTR *pbstrSourceLine) override
    {
        if (!pbstrSourceLine || !tt_mem_writable(pbstrSourceLine, sizeof(BSTR))) return E_POINTER;
        *pbstrSourceLine = nullptr;
        if (src_line_.empty()) return E_FAIL;
        *pbstrSourceLine = alloc_bstr(src_line_);
        return *pbstrSourceLine ? S_OK : E_OUTOFMEMORY;
    }
};

/* Minimal ITypeInfo representing IDispatch (base interface of ScriptTypeInfoObj). */
class DispatchBaseTypeInfoObj final : public ITypeInfo {
    LONG refs_ = 1;
    ~DispatchBaseTypeInfoObj() = default;

    static const char *const *dispatch_methods()
    {
        static const char *const kNames[7] = {
            "QueryInterface", "AddRef", "Release",
            "GetTypeInfoCount", "GetTypeInfo", "GetIDsOfNames", "Invoke"
        };
        return kNames;
    }
public:
    static int find_dispatch_method(const std::u16string &nm)
    {
        const char *const *names = dispatch_methods();
        for (int i = 0; i < 7; i++) {
            if (script_ieq(nm, ascii_to_u16(names[i]))) return i;
        }
        return -1;
    }
    static FUNCDESC *alloc_dispatch_funcdesc(int idx)
    {
        auto *fd = new (std::nothrow) FUNCDESC{};
        if (!fd) return nullptr;
        fd->memid = (MEMBERID)(0x60000000 + idx);
        fd->funckind = 4 /* FUNC_DISPATCH */;
        fd->invkind = 1 /* INVOKE_FUNC */;
        fd->callconv = 4 /* CC_STDCALL */;
        fd->elemdescFunc.tdesc.vt = VT_VOID;
        return fd;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_ITypeInfo_) {
            AddRef();
            *out = static_cast<ITypeInfo *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
        *pp = nullptr;
        auto *a = new (std::nothrow) TYPEATTR{};
        if (!a) return E_OUTOFMEMORY;
        a->guid = IID_IDispatch_;
        a->memidConstructor = -1;
        a->memidDestructor = -1;
        a->typekind = 3 /* TKIND_INTERFACE */;
        a->cFuncs = 7;
        a->cbSizeVft = (WORD)(sizeof(void *) * 7);
        a->cbAlignment = 4;
        *pp = a;
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetFuncDesc(UINT idx, FUNCDESC **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
        *pp = nullptr;
        if (idx >= 7) return TYPE_E_ELEMENTNOTFOUND_;
        *pp = alloc_dispatch_funcdesc((int)idx);
        return *pp ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetVarDesc(UINT, VARDESC **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return TYPE_E_ELEMENTNOTFOUND_; }
    HRESULT WINAPI GetNames(MEMBERID memid, BSTR *rg, UINT max_n, UINT *cnt) override
    {
        if (!rg || !cnt || !tt_mem_writable(cnt, sizeof(UINT))) return E_INVALIDARG;
        *cnt = 0;
        int idx = (int)(memid - 0x60000000);
        if (idx < 0 || idx >= 7) return TYPE_E_ELEMENTNOTFOUND_;
        if (max_n > 0) {
            if (!tt_mem_writable(rg, sizeof(BSTR))) return E_INVALIDARG;
            rg[0] = alloc_bstr(ascii_to_u16(dispatch_methods()[idx]));
            *cnt = 1;
        }
        return S_OK;
    }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *) override { return TYPE_E_ELEMENTNOTFOUND_; }
    HRESULT WINAPI GetImplTypeFlags(UINT, INT *) override { return TYPE_E_ELEMENTNOTFOUND_; }
    HRESULT WINAPI GetIDsOfNames(WCHAR **names, UINT cNames, MEMBERID *memids) override
    {
        if (!names || !memids || cNames == 0) return E_INVALIDARG;
        size_t nb = 0, ib = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &nb) || !tt_mem_readable(names, nb) ||
            !tt::checked_mul((size_t)cNames, sizeof(MEMBERID), &ib) || !tt_mem_writable(memids, ib))
            return E_INVALIDARG;
        for (UINT i = 0; i < cNames; i++) memids[i] = -1;
        std::u16string nm;
        if (!safe_read_wstr(names[0], &nm, false)) return E_INVALIDARG;
        int idx = find_dispatch_method(nm);
        if (idx < 0) return DISP_E_UNKNOWNNAME;
        memids[0] = (MEMBERID)(0x60000000 + idx);
        return S_OK;
    }
    HRESULT WINAPI Invoke(void *, MEMBERID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *pName, BSTR *pDoc, DWORD *pHelp, BSTR *pHelpFile) override
    {
        if (pDoc && tt_mem_writable(pDoc, sizeof(BSTR))) *pDoc = nullptr;
        if (pHelp && tt_mem_writable(pHelp, sizeof(DWORD))) *pHelp = 0;
        if (pHelpFile && tt_mem_writable(pHelpFile, sizeof(BSTR))) *pHelpFile = nullptr;
        if (memid == -1) {
            if (pName && tt_mem_writable(pName, sizeof(BSTR))) *pName = alloc_bstr(u"IDispatch");
            return S_OK;
        }
        int idx = (int)(memid - 0x60000000);
        if (idx < 0 || idx >= 7) return TYPE_E_ELEMENTNOTFOUND_;
        if (pName && tt_mem_writable(pName, sizeof(BSTR))) *pName = alloc_bstr(ascii_to_u16(dispatch_methods()[idx]));
        return S_OK;
    }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *p1, BSTR *p2, WORD *p3) override
    {
        if (p1 && tt_mem_writable(p1, sizeof(BSTR))) *p1 = nullptr;
        if (p2 && tt_mem_writable(p2, sizeof(BSTR))) *p2 = nullptr;
        if (p3 && tt_mem_writable(p3, sizeof(WORD))) *p3 = 0;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ITypeInfo **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_FAIL; }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return TYPE_E_BADMODULEKIND_; }
    HRESULT WINAPI CreateInstance(IUnknown *, const GUID &, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return TYPE_E_BADMODULEKIND_; }
    HRESULT WINAPI GetMops(MEMBERID, BSTR *pp) override { if (pp && tt_mem_writable(pp, sizeof(BSTR))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **pp, UINT *idx) override
    {
        if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr;
        if (idx && tt_mem_writable(idx, sizeof(UINT))) *idx = 0;
        return E_NOTIMPL;
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *a) override { delete a; }
    void WINAPI ReleaseFuncDesc(FUNCDESC *f) override { if (!f) return; delete[] f->lprgelemdescParam; delete f; }
    void WINAPI ReleaseVarDesc(VARDESC *v) override { delete v; }
};

struct ScriptTypeMember {
    MEMBERID memid = 0;
    std::u16string name;
    bool is_func = false;
    bool is_sub = false;
    std::vector<std::u16string> params;
};

class ScriptTypeInfoObj final : public ITypeInfo {
    class TypeCompTearOff final : public ITypeComp {
        ScriptTypeInfoObj *p_;
    public:
        explicit TypeCompTearOff(ScriptTypeInfoObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI Bind(WCHAR *szName, ULONG, WORD wFlags, ITypeInfo **ppTInfo, int *pDescKind, BINDPTR *pBindPtr) override
        {
            if (!szName || !ppTInfo || !pDescKind || !pBindPtr ||
                !tt_mem_writable(ppTInfo, sizeof(void *)) ||
                !tt_mem_writable(pDescKind, sizeof(int)) ||
                !tt_mem_writable(pBindPtr, sizeof(BINDPTR)))
                return E_INVALIDARG;
            std::u16string nm;
            if (!safe_read_wstr(szName, &nm, false)) return E_INVALIDARG;
            *ppTInfo = nullptr;
            *pDescKind = 0 /* DESCKIND_NONE */;
            memset(pBindPtr, 0, sizeof(*pBindPtr));
            for (size_t i = 0; i < p_->vars_.size(); i++) {
                if (script_ieq(p_->vars_[i].name, nm)) {
                    if (wFlags == 1 /* INVOKE_FUNC */) return TYPE_E_TYPEMISMATCH_;
                    VARDESC *vd = nullptr;
                    HRESULT hr = p_->GetVarDesc((UINT)i, &vd);
                    if (hr < 0) return hr;
                    p_->AddRef();
                    *ppTInfo = static_cast<ITypeInfo *>(p_);
                    *pDescKind = 2 /* DESCKIND_VARDESC */;
                    pBindPtr->lpvardesc = vd;
                    return S_OK;
                }
            }
            for (size_t i = 0; i < p_->funcs_.size(); i++) {
                if (script_ieq(p_->funcs_[i].name, nm)) {
                    FUNCDESC *fd = nullptr;
                    HRESULT hr = p_->GetFuncDesc((UINT)i, &fd);
                    if (hr < 0) return hr;
                    p_->AddRef();
                    *ppTInfo = static_cast<ITypeInfo *>(p_);
                    *pDescKind = 1 /* DESCKIND_FUNCDESC */;
                    pBindPtr->lpfuncdesc = fd;
                    return S_OK;
                }
            }
            int dm = DispatchBaseTypeInfoObj::find_dispatch_method(nm);
            if (dm >= 0) {
                auto *base = new (std::nothrow) DispatchBaseTypeInfoObj();
                if (!base) return E_OUTOFMEMORY;
                FUNCDESC *fd = DispatchBaseTypeInfoObj::alloc_dispatch_funcdesc(dm);
                if (!fd) { base->Release(); return E_OUTOFMEMORY; }
                *ppTInfo = static_cast<ITypeInfo *>(base);
                *pDescKind = 1 /* DESCKIND_FUNCDESC */;
                pBindPtr->lpfuncdesc = fd;
                return S_OK;
            }
            return S_OK;
        }
        HRESULT WINAPI BindType(WCHAR *szName, ULONG, ITypeInfo **ppTInfo, ITypeComp **ppTComp) override
        {
            if (!szName || !ppTInfo || !ppTComp ||
                !tt_mem_writable(ppTInfo, sizeof(void *)) ||
                !tt_mem_writable(ppTComp, sizeof(void *)))
                return E_INVALIDARG;
            *ppTInfo = nullptr;
            *ppTComp = nullptr;
            return S_OK;
        }
    };

    LONG refs_ = 1;
    std::u16string type_name_;
    LCID lcid_ = 0;
    std::vector<ScriptTypeMember> vars_;
    std::vector<ScriptTypeMember> funcs_;
    TypeCompTearOff tc_{ this };
    ~ScriptTypeInfoObj() = default;
public:
    ScriptTypeInfoObj(std::u16string type_name, LCID lcid,
                      std::vector<ScriptTypeMember> vars, std::vector<ScriptTypeMember> funcs)
        : type_name_(std::move(type_name)), lcid_(lcid),
          vars_(std::move(vars)), funcs_(std::move(funcs)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_ITypeInfo_) {
            AddRef();
            *out = static_cast<ITypeInfo *>(this);
            return S_OK;
        }
        if (*p == IID_ITypeComp_) {
            AddRef();
            *out = static_cast<ITypeComp *>(&tc_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI GetTypeAttr(TYPEATTR **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
        *pp = nullptr;
        auto *a = new (std::nothrow) TYPEATTR{};
        if (!a) return E_OUTOFMEMORY;
        a->guid = IID_IScriptTypeInfo_;
        a->lcid = lcid_;
        a->memidConstructor = -1;
        a->memidDestructor = -1;
        a->cbSizeInstance = 4;
        a->typekind = 4 /* TKIND_DISPATCH */;
        a->cFuncs = (WORD)funcs_.size();
        a->cVars = (WORD)vars_.size();
        a->cImplTypes = 1;
        a->cbSizeVft = (WORD)(sizeof(void *) * 7);
        a->cbAlignment = 4;
        a->wTypeFlags = 0x1000 /* TYPEFLAG_FDISPATCHABLE */;
        *pp = a;
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
        AddRef();
        *pp = static_cast<ITypeComp *>(&tc_);
        return S_OK;
    }
    HRESULT WINAPI GetFuncDesc(UINT idx, FUNCDESC **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
        *pp = nullptr;
        if (idx >= funcs_.size()) return TYPE_E_ELEMENTNOTFOUND_;
        const auto &fn = funcs_[idx];
        auto *fd = new (std::nothrow) FUNCDESC{};
        if (!fd) return E_OUTOFMEMORY;
        fd->memid = fn.memid;
        fd->funckind = 4 /* FUNC_DISPATCH */;
        fd->invkind = 1 /* INVOKE_FUNC */;
        fd->callconv = 4 /* CC_STDCALL */;
        fd->cParams = (SHORT)fn.params.size();
        fd->elemdescFunc.tdesc.vt = fn.is_sub ? VT_VOID : VT_VARIANT;
        if (!fn.params.empty()) {
            fd->lprgelemdescParam = new (std::nothrow) ELEMDESC[fn.params.size()]{};
            if (!fd->lprgelemdescParam) { delete fd; return E_OUTOFMEMORY; }
            for (size_t i = 0; i < fn.params.size(); i++)
                fd->lprgelemdescParam[i].tdesc.vt = VT_VARIANT;
        }
        *pp = fd;
        return S_OK;
    }
    HRESULT WINAPI GetVarDesc(UINT idx, VARDESC **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
        *pp = nullptr;
        if (idx >= vars_.size()) return TYPE_E_ELEMENTNOTFOUND_;
        auto *vd = new (std::nothrow) VARDESC{};
        if (!vd) return E_OUTOFMEMORY;
        vd->memid = vars_[idx].memid;
        vd->varkind = 3 /* VAR_DISPATCH */;
        vd->elemdescVar.tdesc.vt = VT_VARIANT;
        *pp = vd;
        return S_OK;
    }
    HRESULT WINAPI GetNames(MEMBERID memid, BSTR *rg, UINT max_n, UINT *cnt) override
    {
        if (!rg || !cnt || !tt_mem_writable(cnt, sizeof(UINT))) return E_INVALIDARG;
        *cnt = 0;
        for (const auto &v : vars_) {
            if (v.memid == memid) {
                if (max_n > 0) {
                    if (!tt_mem_writable(rg, sizeof(BSTR))) return E_INVALIDARG;
                    rg[0] = alloc_bstr(v.name);
                    *cnt = 1;
                }
                return S_OK;
            }
        }
        for (const auto &f : funcs_) {
            if (f.memid == memid) {
                UINT want = 1u + (UINT)f.params.size();
                UINT n = want < max_n ? want : max_n;
                if (n > 0) {
                    size_t bytes = 0;
                    if (!tt::checked_mul((size_t)n, sizeof(BSTR), &bytes) || !tt_mem_writable(rg, bytes))
                        return E_INVALIDARG;
                    rg[0] = alloc_bstr(f.name);
                    for (UINT i = 1; i < n; i++) rg[i] = alloc_bstr(f.params[i - 1]);
                }
                *cnt = n;
                return S_OK;
            }
        }
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetRefTypeOfImplType(UINT idx, HREFTYPE *pRef) override
    {
        if (!pRef || !tt_mem_writable(pRef, sizeof(HREFTYPE))) return E_INVALIDARG;
        if (idx != 0) return TYPE_E_ELEMENTNOTFOUND_;
        *pRef = 1;
        return S_OK;
    }
    HRESULT WINAPI GetImplTypeFlags(UINT idx, INT *pFlags) override
    {
        if (!pFlags || !tt_mem_writable(pFlags, sizeof(INT))) return E_INVALIDARG;
        if (idx != 0) return TYPE_E_ELEMENTNOTFOUND_;
        *pFlags = 0;
        return S_OK;
    }
    HRESULT WINAPI GetIDsOfNames(WCHAR **names, UINT cNames, MEMBERID *memids) override
    {
        if (!names || !memids || cNames == 0) return E_INVALIDARG;
        size_t nb = 0, ib = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &nb) || !tt_mem_readable(names, nb) ||
            !tt::checked_mul((size_t)cNames, sizeof(MEMBERID), &ib) || !tt_mem_writable(memids, ib))
            return E_INVALIDARG;
        for (UINT i = 0; i < cNames; i++) memids[i] = -1;
        std::u16string nm;
        if (!safe_read_wstr(names[0], &nm, false)) return E_INVALIDARG;
        for (const auto &v : vars_) {
            if (script_ieq(v.name, nm)) { memids[0] = v.memid; return S_OK; }
        }
        for (const auto &f : funcs_) {
            if (script_ieq(f.name, nm)) { memids[0] = f.memid; return S_OK; }
        }
        int dm = DispatchBaseTypeInfoObj::find_dispatch_method(nm);
        if (dm >= 0) { memids[0] = (MEMBERID)(0x60000000 + dm); return S_OK; }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(void *, MEMBERID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *pName, BSTR *pDoc, DWORD *pHelp, BSTR *pHelpFile) override
    {
        if (pDoc && tt_mem_writable(pDoc, sizeof(BSTR))) *pDoc = nullptr;
        if (pHelp && tt_mem_writable(pHelp, sizeof(DWORD))) *pHelp = 0;
        if (pHelpFile && tt_mem_writable(pHelpFile, sizeof(BSTR))) *pHelpFile = nullptr;
        if (memid == -1) {
            if (pName && tt_mem_writable(pName, sizeof(BSTR))) *pName = alloc_bstr(type_name_);
            return S_OK;
        }
        for (const auto &v : vars_) {
            if (v.memid == memid) {
                if (pName && tt_mem_writable(pName, sizeof(BSTR))) *pName = alloc_bstr(v.name);
                return S_OK;
            }
        }
        for (const auto &f : funcs_) {
            if (f.memid == memid) {
                if (pName && tt_mem_writable(pName, sizeof(BSTR))) *pName = alloc_bstr(f.name);
                return S_OK;
            }
        }
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *p1, BSTR *p2, WORD *p3) override
    {
        if (p1 && tt_mem_writable(p1, sizeof(BSTR))) *p1 = nullptr;
        if (p2 && tt_mem_writable(p2, sizeof(BSTR))) *p2 = nullptr;
        if (p3 && tt_mem_writable(p3, sizeof(WORD))) *p3 = 0;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE hRef, ITypeInfo **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
        *pp = nullptr;
        if (hRef == (HREFTYPE)-1) return E_INVALIDARG;
        if (hRef == 0) { AddRef(); *pp = static_cast<ITypeInfo *>(this); return S_OK; }
        if (hRef == 1) {
            auto *base = new (std::nothrow) DispatchBaseTypeInfoObj();
            if (!base) return E_OUTOFMEMORY;
            *pp = base;
            return S_OK;
        }
        return E_FAIL;
    }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
        *pp = nullptr;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI CreateInstance(IUnknown *, const GUID &, void **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
        *pp = nullptr;
        return TYPE_E_BADMODULEKIND_;
    }
    HRESULT WINAPI GetMops(MEMBERID memid, BSTR *pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(BSTR))) return E_INVALIDARG;
        *pp = nullptr;
        if (memid == -1 /* MEMBERID_NIL */) return S_OK;
        for (const auto &v : vars_) if (v.memid == memid) return S_OK;
        for (const auto &f : funcs_) if (f.memid == memid) return S_OK;
        return TYPE_E_ELEMENTNOTFOUND_;
    }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **pp, UINT *idx) override
    {
        if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr;
        if (idx && tt_mem_writable(idx, sizeof(UINT))) *idx = 0;
        return E_NOTIMPL;
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *a) override { delete a; }
    void WINAPI ReleaseFuncDesc(FUNCDESC *f) override { if (!f) return; delete[] f->lprgelemdescParam; delete f; }
    void WINAPI ReleaseVarDesc(VARDESC *v) override { delete v; }
};

class ScriptDispatchObj;

static bool try_addref_atomic(LONG *refs)
{
    LONG cur = __atomic_load_n(refs, __ATOMIC_ACQUIRE);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
    return false;
}

struct ScriptNamedItem {
    std::u16string name;
    DWORD flags = 0;
    ComBox<IUnknown> unk;
    ComBox<ScriptDispatchObj> code_disp;
};

struct VbsClassMember {
    std::u16string name;
    bool is_func = false;
    bool is_sub = false;
    std::vector<std::u16string> params;
};

struct VbsClassDef {
    std::u16string name;
    std::vector<VbsClassMember> members;
};

struct ScriptRuntimeState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool closed = false;
    bool is_vbscript = false;
    bool option_explicit = false;
    uint32_t invoke_version = 0;
    LCID lcid = 0x0409;
    LONG err_number = 0;
    std::u16string err_source;
    std::u16string err_desc;
    std::u16string err_help;
    DWORD err_help_ctx = 0;
    bool on_error_resume_next = false;
    int resume_next_depth = 0;
    std::weak_ptr<ComHolder<ScriptDispatchObj>> global_scope; /* non-owning; avoids cycle & lock-order issues */
    ComBox<IActiveScriptSite_> site;
    std::vector<ScriptNamedItem> named_items;
    std::vector<VbsClassDef> vbs_classes;
    IVariantChangeType_ *vct = nullptr; /* non-owning, guarded by mu + try_addref_atomic(vct_refs) */
    LONG *vct_refs = nullptr;
    ComBox<ScriptDispatchObj> obj_proto, arr_proto, fn_proto, str_proto, num_proto, bool_proto, err_proto, date_proto, regexp_proto, enum_proto;
    std::vector<ComBox<ScriptDispatchObj>> sub_protos;

    ~ScriptRuntimeState()
    {
        ComBox<IActiveScriptSite_> s;
        std::vector<ScriptNamedItem> items;
        ComBox<ScriptDispatchObj> p0, p1, p2, p3, p4, p5, p6, p7, p8, p9;
        std::vector<ComBox<ScriptDispatchObj>> sp;
        s.swap(site);
        items.swap(named_items);
        p0.swap(obj_proto); p1.swap(arr_proto); p2.swap(fn_proto);
        p3.swap(str_proto); p4.swap(num_proto); p5.swap(bool_proto);
        p6.swap(err_proto); p7.swap(date_proto); p8.swap(regexp_proto); p9.swap(enum_proto);
        sp.swap(sub_protos);
        s.reset();
        items.clear();
        sp.clear();
        p0.reset(); p1.reset(); p2.reset(); p3.reset(); p4.reset();
        p5.reset(); p6.reset(); p7.reset(); p8.reset(); p9.reset();
        pthread_mutex_destroy(&mu);
    }
};

static thread_local bool g_script_has_caller = false;
static thread_local IServiceProvider_ *g_script_ext_caller = nullptr;

struct ScriptCallerGuard {
    bool prev_has;
    IServiceProvider_ *prev_sp;
    IServiceProvider_ *held_sp = nullptr;
    ScriptCallerGuard(bool has, IServiceProvider_ *sp)
        : prev_has(g_script_has_caller), prev_sp(g_script_ext_caller)
    {
        if (sp && probe_com_ptr(sp)) {
            sp->AddRef();
            held_sp = sp;
        }
        g_script_has_caller = has;
        g_script_ext_caller = held_sp;
    }
    ~ScriptCallerGuard()
    {
        g_script_has_caller = prev_has;
        g_script_ext_caller = prev_sp;
        if (held_sp) held_sp->Release();
    }
    ScriptCallerGuard(const ScriptCallerGuard &) = delete;
    ScriptCallerGuard &operator=(const ScriptCallerGuard &) = delete;
};

class ScriptCallerSP final : public IServiceProvider_ {
    LONG refs_ = 1;
    std::shared_ptr<ScriptRuntimeState> st_;
    bool has_caller_;
    IServiceProvider_ *ext_caller_;
public:
    ScriptCallerSP(std::shared_ptr<ScriptRuntimeState> st, bool has_caller, IServiceProvider_ *ext_caller)
        : st_(std::move(st)), has_caller_(has_caller), ext_caller_(ext_caller)
    {
        if (ext_caller_ && probe_com_ptr(ext_caller_)) ext_caller_->AddRef();
        else ext_caller_ = nullptr;
    }
    ~ScriptCallerSP()
    {
        if (ext_caller_) ext_caller_->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_IServiceProvider_) {
            AddRef();
            *out = static_cast<IServiceProvider_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) override
    {
        if (!ppvObject || !tt_mem_writable(ppvObject, sizeof(void *))) return E_POINTER;
        *ppvObject = nullptr;
        const GUID *gs = tt_refiid_ptr(guidService);
        const GUID *rp = tt_refiid_ptr(riid);
        if (!gs || !rp || !tt_mem_readable(gs, sizeof(GUID)) || !tt_mem_readable(rp, sizeof(GUID)))
            return E_INVALIDARG;
        GUID svc = *gs, iid = *rp;
        if (svc == SID_VariantConversion_) {
            if (!(iid == IID_IUnknown || iid == IID_IVariantChangeType_)) return E_NOINTERFACE;
            if (!st_) return E_NOINTERFACE;
            IVariantChangeType_ *v = nullptr;
            pthread_mutex_lock(&st_->mu);
            if (st_->vct && st_->vct_refs && try_addref_atomic(st_->vct_refs)) v = st_->vct;
            pthread_mutex_unlock(&st_->mu);
            if (!v) return E_NOINTERFACE;
            HRESULT hr = v->QueryInterface(iid, ppvObject);
            v->Release();
            return hr;
        }
        if (svc == IID_IActiveScriptSite_) {
            if (!st_) return E_NOINTERFACE;
            ComBox<IActiveScriptSite_> s;
            pthread_mutex_lock(&st_->mu);
            s = st_->site;
            pthread_mutex_unlock(&st_->mu);
            if (!s) return E_NOINTERFACE;
            return s->ptr->QueryInterface(iid, ppvObject);
        }
        if (svc == SID_GetCaller_) {
            if (!has_caller_) return E_NOINTERFACE;
            if (!ext_caller_) { *ppvObject = nullptr; return S_OK; }
            return ext_caller_->QueryInterface(iid, ppvObject);
        }
        return E_NOINTERFACE;
    }
};

enum JsBuiltinId {
    JSB_NONE = 0,
    JSB_EVAL, JSB_ISNAN, JSB_ISFINITE, JSB_PARSEINT, JSB_PARSEFLOAT,
    JSB_ENCODEURI, JSB_DECODEURI, JSB_ENCODEURICOMP, JSB_DECODEURICOMP, JSB_ESCAPE, JSB_UNESCAPE,
    JSB_SCRIPTENGINE, JSB_SCRIPTENGINE_MAJOR, JSB_SCRIPTENGINE_MINOR, JSB_SCRIPTENGINE_BUILD,
    JSB_MATH_MAX, JSB_MATH_MIN, JSB_MATH_ABS, JSB_MATH_FLOOR, JSB_MATH_CEIL, JSB_MATH_ROUND,
    JSB_MATH_POW, JSB_MATH_SQRT, JSB_MATH_SIN, JSB_MATH_COS, JSB_MATH_TAN,
    JSB_MATH_ASIN, JSB_MATH_ACOS, JSB_MATH_ATAN, JSB_MATH_ATAN2, JSB_MATH_EXP, JSB_MATH_LOG, JSB_MATH_RANDOM,
    JSB_OBJ_CTOR, JSB_ARR_CTOR, JSB_STR_CTOR, JSB_NUM_CTOR, JSB_BOOL_CTOR, JSB_ERR_CTOR, JSB_DATE_CTOR, JSB_FN_CTOR, JSB_ENUM_CTOR,
    JSB_ENUM_ATEND, JSB_ENUM_ITEM, JSB_ENUM_MOVENEXT, JSB_ENUM_MOVEFIRST,
    JSB_OBJ_TOSTRING, JSB_OBJ_VALUEOF, JSB_OBJ_TOLOCALESTR, JSB_OBJ_HASOWNPROP, JSB_OBJ_ISPROTOOF, JSB_OBJ_PROPISENUM,
    JSB_FN_CALL, JSB_FN_APPLY, JSB_FN_TOSTRING,
    JSB_ARR_PUSH, JSB_ARR_POP, JSB_ARR_SHIFT, JSB_ARR_UNSHIFT, JSB_ARR_JOIN, JSB_ARR_TOSTRING,
    JSB_ARR_SLICE, JSB_ARR_SPLICE, JSB_ARR_CONCAT, JSB_ARR_REVERSE, JSB_ARR_SORT, JSB_ARR_INDEXOF, JSB_ARR_LASTINDEXOF,
    JSB_STR_CHARAT, JSB_STR_CHARCODEAT, JSB_STR_INDEXOF, JSB_STR_LASTINDEXOF, JSB_STR_SUBSTRING, JSB_STR_SUBSTR,
    JSB_STR_SLICE, JSB_STR_SPLIT, JSB_STR_TOLOWER, JSB_STR_TOUPPER, JSB_STR_TRIM, JSB_STR_CONCAT,
    JSB_STR_TOSTRING, JSB_STR_VALUEOF, JSB_STR_FROMCHARCODE, JSB_STR_REPLACE, JSB_STR_LOCALECOMPARE,
    JSB_STR_HTML, JSB_STR_MATCH, JSB_STR_SEARCH,
    JSB_NUM_TOSTRING, JSB_NUM_VALUEOF, JSB_NUM_TOFIXED, JSB_NUM_TOEXPONENTIAL, JSB_NUM_TOPRECISION, JSB_NUM_TOLOCALESTR,
    JSB_BOOL_TOSTRING, JSB_BOOL_VALUEOF,
    JSB_ERR_TOSTRING,
    JSB_DATE_GETTIME, JSB_DATE_VALUEOF, JSB_DATE_TOSTRING, JSB_DATE_TOUTCSTRING, JSB_DATE_TODATESTRING,
    JSB_DATE_TOTIMESTRING, JSB_DATE_TOLOCALESTR, JSB_DATE_TOLOCALEDATESTR, JSB_DATE_TOLOCALETIMESTR,
    JSB_DATE_GETFULLYEAR, JSB_DATE_GETUTCFULLYEAR, JSB_DATE_GETYEAR,
    JSB_DATE_GETMONTH, JSB_DATE_GETUTCMONTH, JSB_DATE_GETDATE, JSB_DATE_GETUTCDATE,
    JSB_DATE_GETDAY, JSB_DATE_GETUTCDAY, JSB_DATE_GETHOURS, JSB_DATE_GETUTCHOURS,
    JSB_DATE_GETMINUTES, JSB_DATE_GETUTCMINUTES, JSB_DATE_GETSECONDS, JSB_DATE_GETUTCSECONDS,
    JSB_DATE_GETMS, JSB_DATE_GETUTCMS, JSB_DATE_GETTZOFFSET,
    JSB_DATE_SETTIME, JSB_DATE_SETMS, JSB_DATE_SETUTCMS, JSB_DATE_SETSEC, JSB_DATE_SETUTCSEC,
    JSB_DATE_SETMIN, JSB_DATE_SETUTCMIN, JSB_DATE_SETHOURS, JSB_DATE_SETUTCHOURS,
    JSB_DATE_SETDATE, JSB_DATE_SETUTCDATE, JSB_DATE_SETMONTH, JSB_DATE_SETUTCMONTH,
    JSB_DATE_SETFULLYEAR, JSB_DATE_SETUTCFULLYEAR, JSB_DATE_SETYEAR,
    JSB_DATE_UTC, JSB_DATE_PARSE,
    JSB_RE_EXEC, JSB_RE_TEST, JSB_RE_TOSTRING,
    JSB_VBS_ERR_CLEAR, JSB_VBS_ERR_RAISE
};

struct ScriptVbsErrorScope {
    std::shared_ptr<ScriptRuntimeState> st;
    bool active = false;
    bool prev_resume = false;
    int prev_depth = 0;
    ScriptVbsErrorScope(const std::shared_ptr<ScriptRuntimeState> &s, bool top_level) : st(s)
    {
        if (!st || !st->is_vbscript) return;
        active = true;
        pthread_mutex_lock(&st->mu);
        prev_resume = st->on_error_resume_next;
        prev_depth = st->resume_next_depth;
        st->on_error_resume_next = false;
        if (top_level) {
            st->resume_next_depth = 0;
            st->err_number = 0; st->err_source.clear(); st->err_desc.clear();
            st->err_help.clear(); st->err_help_ctx = 0;
        } else if (prev_resume) {
            st->resume_next_depth++;
        }
        pthread_mutex_unlock(&st->mu);
    }
    ~ScriptVbsErrorScope()
    {
        if (!active) return;
        pthread_mutex_lock(&st->mu);
        st->on_error_resume_next = prev_resume;
        st->resume_next_depth = prev_depth;
        pthread_mutex_unlock(&st->mu);
    }
};

struct ScriptFlow {
    enum Kind { NONE = 0, RETURN, BREAK, CONTINUE, THROW } kind = NONE;
    VARIANT val;
    HRESULT throw_hr = S_OK;
    ScriptFlow() { tt_VariantInit(&val); }
    ~ScriptFlow() { tt_VariantClear(&val); }
    void reset() { kind = NONE; tt_VariantClear(&val); throw_hr = S_OK; }
    ScriptFlow(const ScriptFlow &) = delete;
    ScriptFlow &operator=(const ScriptFlow &) = delete;
};

static HRESULT script_eval_block(ScriptDispatchObj *scope, const std::shared_ptr<ScriptRuntimeState> &st,
                                 const std::u16string &code, bool is_expr, VARIANT *out, int depth);
static HRESULT script_eval_block_flow(ScriptDispatchObj *scope, const std::shared_ptr<ScriptRuntimeState> &st,
                                      const std::u16string &code, bool is_expr, VARIANT *out, ScriptFlow *flow, int depth);
static HRESULT script_raise_error(const std::shared_ptr<ScriptRuntimeState> &st, HRESULT scode,
                                  const std::u16string &src, bool has_src,
                                  const std::u16string &desc, bool has_desc,
                                  const std::u16string &help_file = {}, DWORD help_ctx = 0);
static HRESULT script_eval_expr(ScriptDispatchObj *scope, const std::shared_ptr<ScriptRuntimeState> &st,
                                const std::u16string &expr, VARIANT *out, int depth);
static HRESULT script_invoke_builtin(ScriptDispatchObj *fn, int bid, const VARIANT *this_val,
                                     const std::vector<VARIANT> &args, VARIANT *out, IServiceProvider_ *sp);
static HRESULT script_call_external_disp(const std::shared_ptr<ScriptRuntimeState> &st,
                                         IDispatch *disp, const VARIANT *this_val,
                                         const std::vector<VARIANT> &args, WORD wFlags,
                                         VARIANT *out, IServiceProvider_ *ext_sp,
                                         LCID lcid = 0, EXCEPINFO *ext_ei = nullptr);

class ScriptDispatchObj final : public IDispatchEx_ {
    struct Prop {
        DISPID id = 0;
        std::u16string name;
        VarBox val;
        bool is_func = false;
        bool is_sub = false;
        bool is_declared = false;
        bool enumerable = true;
        std::vector<std::u16string> params;
        bool deleted = false;
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<ScriptRuntimeState> state_;
    std::vector<Prop> props_;
    DISPID next_id_ = 1;
    ComBox<ScriptDispatchObj> proto_;
    std::u16string kind_;
    std::u16string custom_type_name_;
    std::u16string proc_body_;
    std::u16string proc_name_;
    std::vector<std::u16string> proc_params_;
    bool proc_is_expr_ = false;
    bool proc_is_sub_ = false;
    int builtin_id_ = JSB_NONE;
    bool is_builtin_native_ = false;
    bool has_prim_ = false;
    VarBox prim_val_;
    ComBox<ScriptDispatchObj> eval_scope_;
    ComBox<ScriptDispatchObj> closure_scope_;
    ComBox<IEnumVARIANT_> enum_var_;
    VarBox enum_cur_;
    bool enum_at_end_ = true;
    double date_ms_ = NAN;

    ~ScriptDispatchObj()
    {
        std::vector<Prop> trash;
        ComBox<ScriptDispatchObj> tp, te, tc;
        ComBox<IEnumVARIANT_> tev;
        VarBox pv, ecv;
        trash.swap(props_);
        tp.swap(proto_);
        te.swap(eval_scope_);
        tc.swap(closure_scope_);
        tev.swap(enum_var_);
        pv.swap(prim_val_);
        ecv.swap(enum_cur_);
        pthread_mutex_destroy(&mu_);
    }

    int find_prop_locked(const std::u16string &nm, bool ci) const
    {
        for (size_t i = 0; i < props_.size(); i++) {
            if (props_[i].deleted) continue;
            if (ci ? script_ieq(props_[i].name, nm) : (props_[i].name == nm)) return (int)i;
        }
        return -1;
    }

    int find_id_locked(DISPID id) const
    {
        for (size_t i = 0; i < props_.size(); i++) {
            if (!props_[i].deleted && props_[i].id == id) return (int)i;
        }
        return -1;
    }

    bool is_closed() const
    {
        if (!state_) return false;
        pthread_mutex_lock(&state_->mu);
        bool c = state_->closed;
        pthread_mutex_unlock(&state_->mu);
        return c;
    }

    bool is_vbs() const { return state_ && state_->is_vbscript; }

public:
    explicit ScriptDispatchObj(std::shared_ptr<ScriptRuntimeState> st = {}, std::u16string kind = u"Object")
        : state_(std::move(st)), kind_(std::move(kind)) {}

    void enum_step_next(bool do_reset)
    {
        ComBox<IEnumVARIANT_> ev;
        pthread_mutex_lock(&mu_);
        ev = enum_var_;
        pthread_mutex_unlock(&mu_);
        if (!ev || !ev->ptr || !probe_com_vtable(ev->ptr, 7)) {
            VarBox drop;
            pthread_mutex_lock(&mu_);
            drop.swap(enum_cur_);
            enum_at_end_ = true;
            pthread_mutex_unlock(&mu_);
            return;
        }
        if (do_reset) (void)ev->ptr->Reset();
        VARIANT nv;
        tt_VariantInit(&nv);
        ULONG fetched = 0;
        HRESULT hr = ev->ptr->Next(1, &nv, &fetched);
        bool at_end = (hr != S_OK || fetched == 0);
        VarBox next_v;
        if (at_end) {
            tt_VariantClear(&nv);
        } else {
            next_v = adopt_var(nv);
        }
        VarBox drop;
        pthread_mutex_lock(&mu_);
        drop.swap(enum_cur_);
        enum_cur_ = std::move(next_v);
        enum_at_end_ = at_end;
        pthread_mutex_unlock(&mu_);
    }
    void enum_init(IEnumVARIANT_ *ev)
    {
        ComBox<IEnumVARIANT_> old;
        pthread_mutex_lock(&mu_);
        old.swap(enum_var_);
        if (ev) enum_var_ = adopt_com(ev);
        enum_at_end_ = !ev;
        pthread_mutex_unlock(&mu_);
        if (ev) enum_step_next(false);
    }
    bool enum_at_end()
    {
        pthread_mutex_lock(&mu_);
        bool e = enum_at_end_;
        pthread_mutex_unlock(&mu_);
        return e;
    }
    bool enum_get_item(VARIANT *out)
    {
        VarBox cur;
        bool at_end = true;
        pthread_mutex_lock(&mu_);
        at_end = enum_at_end_;
        if (!at_end) cur = enum_cur_;
        pthread_mutex_unlock(&mu_);
        if (at_end || !cur || !out) return false;
        return SUCCEEDED(tt_VariantCopy(out, &cur->v));
    }

    void set_proto(ScriptDispatchObj *p)
    {
        if (p) p->AddRef();
        ComBox<ScriptDispatchObj> box = adopt_com(p);
        ComBox<ScriptDispatchObj> old;
        pthread_mutex_lock(&mu_);
        old.swap(proto_);
        proto_ = std::move(box);
        pthread_mutex_unlock(&mu_);
    }

    void set_proc(const std::u16string &body, std::vector<std::u16string> params, bool is_expr,
                  std::u16string proc_name = u"", bool is_sub = false, ScriptDispatchObj *closure = nullptr)
    {
        size_t arity = params.size();
        ComBox<ScriptDispatchObj> cbox;
        if (closure) { closure->AddRef(); cbox = adopt_com(closure); }
        ComBox<ScriptDispatchObj> old_c;
        pthread_mutex_lock(&mu_);
        proc_body_ = body;
        proc_params_ = std::move(params);
        proc_is_expr_ = is_expr;
        proc_name_ = std::move(proc_name);
        proc_is_sub_ = is_sub;
        old_c.swap(closure_scope_);
        closure_scope_ = std::move(cbox);
        pthread_mutex_unlock(&mu_);
        if (!is_vbs() && kind_ == u"Function") {
            VARIANT lv; tt_VariantInit(&lv); lv.vt = VT_I4; lv.lVal = (LONG)arity;
            set_member(u"length", lv, false, false, false, {}, false);
        }
    }

    void set_builtin(int bid, int arity = 0, std::u16string name = u"")
    {
        builtin_id_ = bid;
        is_builtin_native_ = true;
        if (!name.empty()) {
            pthread_mutex_lock(&mu_);
            proc_name_ = std::move(name);
            pthread_mutex_unlock(&mu_);
        }
        if (!is_vbs() && kind_ == u"Function") {
            VARIANT lv; tt_VariantInit(&lv); lv.vt = VT_I4; lv.lVal = (LONG)arity;
            set_member(u"length", lv, false, false, false, {}, false);
        }
    }
    void set_date_ms(double ms) { pthread_mutex_lock(&mu_); date_ms_ = ms; pthread_mutex_unlock(&mu_); }
    double date_ms() { pthread_mutex_lock(&mu_); double d = date_ms_; pthread_mutex_unlock(&mu_); return d; }
    std::u16string proc_name_copy() { pthread_mutex_lock(&mu_); std::u16string s = proc_name_; pthread_mutex_unlock(&mu_); return s; }
    std::u16string proc_body_copy() { pthread_mutex_lock(&mu_); std::u16string s = proc_body_; pthread_mutex_unlock(&mu_); return s; }
    void set_builtin_math_max() { builtin_id_ = JSB_MATH_MAX; is_builtin_native_ = true; }
    void set_builtin_native() { is_builtin_native_ = true; }
    void set_builtin_eval(ScriptDispatchObj *target = nullptr)
    {
        builtin_id_ = JSB_EVAL;
        is_builtin_native_ = true;
        if (target) {
            target->AddRef();
            ComBox<ScriptDispatchObj> box = adopt_com(target);
            ComBox<ScriptDispatchObj> old;
            pthread_mutex_lock(&mu_);
            old.swap(eval_scope_);
            eval_scope_ = std::move(box);
            pthread_mutex_unlock(&mu_);
        }
    }
    void set_prim(const VARIANT &v)
    {
        VARIANT c; tt_VariantInit(&c);
        if (tt_VariantCopy(&c, &v) < 0) tt_VariantInit(&c);
        VarBox nb = adopt_var(c), ob;
        pthread_mutex_lock(&mu_);
        ob.swap(prim_val_);
        prim_val_ = std::move(nb);
        has_prim_ = true;
        pthread_mutex_unlock(&mu_);
    }
    bool get_prim(VARIANT *out)
    {
        VarBox b;
        pthread_mutex_lock(&mu_);
        if (has_prim_) b = prim_val_;
        pthread_mutex_unlock(&mu_);
        if (!b) return false;
        tt_VariantInit(out);
        return tt_VariantCopy(out, &b->v) >= 0;
    }
    ComBox<ScriptDispatchObj> get_eval_scope()
    {
        ComBox<ScriptDispatchObj> r;
        pthread_mutex_lock(&mu_);
        r = eval_scope_;
        pthread_mutex_unlock(&mu_);
        return r;
    }
    ComBox<ScriptDispatchObj> get_proto()
    {
        ComBox<ScriptDispatchObj> r;
        pthread_mutex_lock(&mu_);
        r = proto_;
        pthread_mutex_unlock(&mu_);
        return r;
    }
    std::shared_ptr<ScriptRuntimeState> state() const { return state_; }
    int builtin_id() const { return builtin_id_; }
    void set_custom_type_name(std::u16string nm)
    {
        pthread_mutex_lock(&mu_);
        custom_type_name_ = std::move(nm);
        pthread_mutex_unlock(&mu_);
    }
    std::u16string custom_type_name()
    {
        pthread_mutex_lock(&mu_);
        auto s = custom_type_name_;
        pthread_mutex_unlock(&mu_);
        return s;
    }
    bool is_builtin_native() const { return is_builtin_native_; }
    bool is_script_func() const { return kind_ == u"Function"; }
    const std::u16string &kind() const { return kind_; }
    std::vector<std::u16string> proc_params_copy()
    {
        pthread_mutex_lock(&mu_);
        auto p = proc_params_;
        pthread_mutex_unlock(&mu_);
        return p;
    }
    bool has_own_member(const std::u16string &nm)
    {
        pthread_mutex_lock(&mu_);
        bool ok = find_prop_locked(nm, is_vbs()) >= 0;
        pthread_mutex_unlock(&mu_);
        return ok;
    }
    bool has_own_enumerable(const std::u16string &nm)
    {
        pthread_mutex_lock(&mu_);
        int idx = find_prop_locked(nm, is_vbs());
        bool ok = idx >= 0 && props_[(size_t)idx].enumerable;
        pthread_mutex_unlock(&mu_);
        return ok;
    }
    std::vector<std::u16string> list_enumerable_keys()
    {
        std::vector<std::u16string> keys;
        pthread_mutex_lock(&mu_);
        for (const auto &pr : props_) {
            if (!pr.deleted && pr.enumerable) keys.push_back(pr.name);
        }
        pthread_mutex_unlock(&mu_);
        return keys;
    }
    bool delete_member(const std::u16string &nm)
    {
        VarBox old;
        pthread_mutex_lock(&mu_);
        int idx = find_prop_locked(nm, is_vbs());
        if (idx >= 0) {
            props_[(size_t)idx].deleted = true;
            old.swap(props_[(size_t)idx].val);
        }
        pthread_mutex_unlock(&mu_);
        return true;
    }
    bool is_proto_of(ScriptDispatchObj *other)
    {
        if (!other) return false;
        ComBox<ScriptDispatchObj> cur = other->get_proto();
        for (int hop = 0; cur && hop < 16; hop++) {
            if (cur->ptr == this) return true;
            cur = cur->ptr->get_proto();
        }
        return false;
    }

    void clear_props()
    {
        std::vector<Prop> trash;
        ComBox<ScriptDispatchObj> tp, te, tc;
        ComBox<IEnumVARIANT_> tev;
        VarBox pv, ec;
        pthread_mutex_lock(&mu_);
        trash.swap(props_);
        tp.swap(proto_);
        te.swap(eval_scope_);
        tc.swap(closure_scope_);
        pv.swap(prim_val_);
        tev.swap(enum_var_);
        ec.swap(enum_cur_);
        enum_at_end_ = true;
        pthread_mutex_unlock(&mu_);
    }

    void clear_tree(int depth = 0)
    {
        std::vector<Prop> trash;
        ComBox<ScriptDispatchObj> tp, te, tc;
        ComBox<IEnumVARIANT_> tev;
        VarBox pv, ec;
        pthread_mutex_lock(&mu_);
        trash.swap(props_);
        tp.swap(proto_);
        te.swap(eval_scope_);
        tc.swap(closure_scope_);
        tev.swap(enum_var_);
        ec.swap(enum_cur_);
        enum_at_end_ = true;
        pv.swap(prim_val_);
        pthread_mutex_unlock(&mu_);
        if (depth < 3) {
            for (const auto &pr : trash) {
                if (pr.val && pr.val->v.vt == VT_DISPATCH && pr.val->v.pdispVal) {
                    void *raw = nullptr;
                    if (SUCCEEDED(pr.val->v.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                        auto *sd = static_cast<ScriptDispatchObj *>(raw);
                        sd->clear_tree(depth + 1);
                        sd->Release();
                    }
                }
            }
            if (tp) tp->ptr->clear_tree(depth + 1);
        }
    }

    bool has_declared_var(const std::u16string &nm)
    {
        bool ci = is_vbs();
        pthread_mutex_lock(&mu_);
        int idx = find_prop_locked(nm, ci);
        bool ok = idx >= 0 && props_[(size_t)idx].is_declared;
        pthread_mutex_unlock(&mu_);
        return ok;
    }

    void set_member(const std::u16string &nm, const VARIANT &val, bool declared,
                    bool is_func = false, bool is_sub = false, std::vector<std::u16string> params = {},
                    bool enumerable = true)
    {
        VARIANT copy;
        tt_VariantInit(&copy);
        if (tt_VariantCopy(&copy, &val) < 0) tt_VariantInit(&copy);
        VarBox vb = adopt_var(copy);
        VarBox old;
        bool ci = is_vbs();
        pthread_mutex_lock(&mu_);
        int idx = find_prop_locked(nm, ci);
        if (idx >= 0) {
            Prop &pr = props_[(size_t)idx];
            old.swap(pr.val);
            pr.val = std::move(vb);
            if (declared) pr.is_declared = true;
            if (is_func) { pr.is_func = true; pr.is_sub = is_sub; pr.params = std::move(params); }
        } else {
            Prop pr;
            pr.id = next_id_++;
            pr.name = nm;
            pr.val = std::move(vb);
            pr.is_declared = declared;
            pr.is_func = is_func;
            pr.is_sub = is_sub;
            pr.enumerable = enumerable;
            pr.params = std::move(params);
            props_.push_back(std::move(pr));
        }
        pthread_mutex_unlock(&mu_);
    }

    bool get_member(const std::u16string &nm, VARIANT *out, bool ci_override = false, int depth = 0)
    {
        if (depth > 8) return false;
        bool ci = ci_override || is_vbs();
        VarBox vb;
        ComBox<ScriptDispatchObj> pr;
        pthread_mutex_lock(&mu_);
        int idx = find_prop_locked(nm, ci);
        if (idx >= 0) vb = props_[(size_t)idx].val;
        else pr = proto_;
        pthread_mutex_unlock(&mu_);
        if (vb) {
            tt_VariantInit(out);
            return tt_VariantCopy(out, &vb->v) >= 0;
        }
        if (pr) return pr->ptr->get_member(nm, out, ci_override, depth + 1);
        return false;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_IDispatch_ || *p == IID_IDispatchEx_) {
            AddRef();
            *out = static_cast<IDispatchEx_ *>(this);
            return S_OK;
        }
        if (*p == IID_TT_ScriptDispatchInternal_) {
            AddRef();
            *out = static_cast<ScriptDispatchObj *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) override
    {
        if (!pctinfo || !tt_mem_writable(pctinfo, sizeof(UINT))) return E_POINTER;
        *pctinfo = 1;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT iTInfo, LCID lcid, ITypeInfo **ppTInfo) override
    {
        if (!ppTInfo || !tt_mem_writable(ppTInfo, sizeof(void *))) return E_POINTER;
        *ppTInfo = nullptr;
        if (iTInfo != 0) return DISP_E_BADINDEX_;
        std::vector<ScriptTypeMember> vars, funcs;
        std::vector<std::u16string> seen_lower;
        bool vbs = is_vbs();
        pthread_mutex_lock(&mu_);
        for (const auto &pr : props_) {
            if (pr.deleted || !pr.is_declared) continue;
            if (!vbs) {
                std::u16string lo = script_ascii_lower(pr.name);
                for (const auto &s : seen_lower) {
                    if (s == lo) {
                        pthread_mutex_unlock(&mu_);
                        return TYPE_E_AMBIGUOUSNAME_;
                    }
                }
                seen_lower.push_back(std::move(lo));
            }
            ScriptTypeMember m;
            m.memid = pr.id;
            m.name = pr.name;
            m.is_func = pr.is_func;
            m.is_sub = pr.is_sub;
            m.params = pr.params;
            if (pr.is_func) funcs.push_back(std::move(m));
            else vars.push_back(std::move(m));
        }
        std::u16string tname = custom_type_name_;
        pthread_mutex_unlock(&mu_);
        if (tname.empty()) tname = vbs ? u"VBScriptTypeInfo" : u"JScriptTypeInfo";
        *ppTInfo = new (std::nothrow) ScriptTypeInfoObj(std::move(tname),
                                                        lcid, std::move(vars), std::move(funcs));
        return *ppTInfo ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **rgszNames, UINT cNames, LCID, DISPID *rgDispId) override
    {
        if (!rgszNames || !rgDispId || cNames == 0) return E_INVALIDARG;
        size_t nb = 0, ib = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &nb) || !tt_mem_readable(rgszNames, nb)) return E_INVALIDARG;
        if (!tt::checked_mul((size_t)cNames, sizeof(DISPID), &ib) || !tt_mem_writable(rgDispId, ib)) return E_POINTER;
        for (UINT i = 0; i < cNames; i++) rgDispId[i] = -1;
        std::u16string nm;
        if (!safe_read_wstr(rgszNames[0], &nm, false)) return E_INVALIDARG;
        DISPID id = -1;
        HRESULT hr = GetDispID(const_cast<BSTR>(reinterpret_cast<const WCHAR *>(nm.c_str())),
                               is_vbs() ? 0x8u /* fdexNameCaseInsensitive */ : 0u, &id);
        rgDispId[0] = id;
        return hr;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                          VARIANT *pvarRes, EXCEPINFO *pei, UINT *) override
    {
        return InvokeEx(id, lcid, wFlags, pdp, pvarRes, pei, nullptr);
    }

    HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) override
    {
        if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
        *pid = -1;
        std::u16string nm;
        if (!safe_read_wstr(bstrName, &nm, false)) return E_INVALIDARG;
        bool ci = ((grfdex & 0x8u /* fdexNameCaseInsensitive */) != 0) || is_vbs();
        bool ensure = (grfdex & 2u /* fdexNameEnsure */) != 0;
        ComBox<ScriptDispatchObj> pr;
        pthread_mutex_lock(&mu_);
        int idx = find_prop_locked(nm, ci);
        if (idx >= 0) {
            *pid = props_[(size_t)idx].id;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        pr = proto_;
        pthread_mutex_unlock(&mu_);

        if (pr) {
            VARIANT tmp;
            tt_VariantInit(&tmp);
            if (pr->ptr->get_member(nm, &tmp, ci)) {
                /* Materialize inherited property id on demand so InvokeEx finds it. */
                set_member(nm, tmp, false);
                tt_VariantClear(&tmp);
                pthread_mutex_lock(&mu_);
                idx = find_prop_locked(nm, ci);
                if (idx >= 0) *pid = props_[(size_t)idx].id;
                pthread_mutex_unlock(&mu_);
                if (*pid != -1) return S_OK;
            }
        }
        if (ensure) {
            VARIANT empty;
            tt_VariantInit(&empty);
            set_member(nm, empty, false);
            pthread_mutex_lock(&mu_);
            idx = find_prop_locked(nm, ci);
            if (idx >= 0) *pid = props_[(size_t)idx].id;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        return DISP_E_UNKNOWNNAME;
    }

    HRESULT call_with_this(const VARIANT *this_val, const std::vector<VARIANT> &args,
                           VARIANT *pvarRes, IServiceProvider_ *pspCaller, bool enter_script = false)
    {
        if (pvarRes) tt_VariantInit(pvarRes);
        if (is_closed()) return E_UNEXPECTED_;
        ScriptDepthGuard dg;
        if (!dg.ok) return E_FAIL;
        if (builtin_id_ != JSB_NONE) {
            return script_invoke_builtin(this, builtin_id_, this_val, args, pvarRes, pspCaller);
        }
        std::u16string body, pname;
        std::vector<std::u16string> params;
        bool is_expr = false, is_sub = false;
        ComBox<ScriptDispatchObj> closure;
        pthread_mutex_lock(&mu_);
        body = proc_body_;
        pname = proc_name_;
        params = proc_params_;
        is_expr = proc_is_expr_;
        is_sub = proc_is_sub_;
        closure = closure_scope_;
        pthread_mutex_unlock(&mu_);
        ComBox<IActiveScriptSite_> site_ref;
        if (state_) {
            pthread_mutex_lock(&state_->mu);
            site_ref = state_->site;
            pthread_mutex_unlock(&state_->mu);
        }
        ScriptEnterGuard eg(enter_script && site_ref ? site_ref->ptr : nullptr);
        HRESULT hr = S_OK;
        if (!body.empty()) {
            auto *frame = new (std::nothrow) ScriptDispatchObj(state_, u"CallFrame");
            if (!frame) {
                hr = E_OUTOFMEMORY;
            } else {
                if (closure) frame->set_proto(closure->ptr);
                if (this_val) frame->set_member(u"this", *this_val, true, false, false, {}, false);
                if (!is_vbs()) {
                    auto *aobj = new (std::nothrow) ScriptDispatchObj(state_, u"Arguments");
                    if (aobj) {
                        if (state_) {
                            ComBox<ScriptDispatchObj> op;
                            pthread_mutex_lock(&state_->mu);
                            op = state_->obj_proto;
                            pthread_mutex_unlock(&state_->mu);
                            if (op) aobj->set_proto(op->ptr);
                        }
                        for (size_t k = 0; k < args.size(); k++) {
                            char ib[32]; snprintf(ib, sizeof ib, "%zu", k);
                            aobj->set_member(ascii_to_u16(ib), args[k], false, false, false, {}, false);
                        }
                        VARIANT lv; tt_VariantInit(&lv); lv.vt = VT_I4; lv.lVal = (LONG)args.size();
                        aobj->set_member(u"length", lv, false, false, false, {}, false);
                        VARIANT cv; tt_VariantInit(&cv); cv.vt = VT_DISPATCH; cv.pdispVal = static_cast<IDispatch *>(this);
                        aobj->set_member(u"callee", cv, false, false, false, {}, false);
                        VARIANT av; tt_VariantInit(&av); av.vt = VT_DISPATCH; av.pdispVal = static_cast<IDispatch *>(aobj);
                        frame->set_member(u"arguments", av, true, false, false, {}, false);
                        aobj->Release();
                    }
                }
                for (size_t k = 0; k < params.size(); k++) {
                    if (k < args.size()) frame->set_member(params[k], args[k], true);
                    else { VARIANT ev; tt_VariantInit(&ev); frame->set_member(params[k], ev, true); }
                }
                if (is_vbs() && !is_sub && !pname.empty()) {
                    VARIANT ev; tt_VariantInit(&ev);
                    frame->set_member(pname, ev, true);
                }
                ScriptFlow flow;
                ScriptCallerGuard caller_guard(true, pspCaller);
                ScriptVbsErrorScope vbs_err_scope(state_, false);
                hr = script_eval_block_flow(frame, state_, body, is_expr, pvarRes, &flow, 0);
                if (FAILED(hr) && vbs_err_scope.prev_resume) hr = S_OK;
                if (SUCCEEDED(hr)) {
                    if (flow.kind == ScriptFlow::RETURN) {
                        if (pvarRes) { tt_VariantClear(pvarRes); tt_VariantCopy(pvarRes, &flow.val); }
                    } else if (flow.kind == ScriptFlow::THROW) {
                        hr = script_raise_error(state_, flow.throw_hr ? flow.throw_hr : E_FAIL,
                                                u"Microsoft JScript runtime error", true,
                                                u"Exception thrown and not caught", true);
                    } else if (is_vbs() && !is_sub && !pname.empty() && pvarRes) {
                        tt_VariantClear(pvarRes);
                        frame->get_member(pname, pvarRes);
                    } else if (!is_expr && pvarRes) {
                        tt_VariantClear(pvarRes);
                    }
                }
                frame->clear_props();
                frame->Release();
            }
        }
        return hr;
    }

    HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                            VARIANT *pvarRes, EXCEPINFO *pei, IServiceProvider_ *pspCaller) override
    {
        if (pvarRes) {
            if (!tt_mem_writable(pvarRes, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(pvarRes);
        }
        if (is_closed()) return E_UNEXPECTED_;

        if (id == 0 /* DISPID_VALUE */) {
            ScriptDepthGuard dg;
            if (!dg.ok) return E_FAIL;
            if (wFlags & DISPATCH_METHOD_) {
                std::vector<VARIANT> args;
                const VARIANT *this_val = nullptr;
                VARIANT this_copy;
                tt_VariantInit(&this_copy);
                if (pdp && tt_mem_readable(pdp, sizeof(DISPPARAMS)) && pdp->cArgs > 0 && pdp->rgvarg) {
                    size_t abytes = 0;
                    if (tt::checked_mul((size_t)pdp->cArgs, sizeof(VARIANT), &abytes) &&
                        tt_mem_readable(pdp->rgvarg, abytes)) {
                        UINT start_rev = pdp->cArgs;
                        UINT end_rev = 0;
                        if (pdp->cNamedArgs > 0 && pdp->rgdispidNamedArgs &&
                            tt_mem_readable(pdp->rgdispidNamedArgs, sizeof(DISPID)) &&
                            pdp->rgdispidNamedArgs[0] == -613 /* DISPID_THIS */) {
                            tt_VariantCopy(&this_copy, &pdp->rgvarg[0]);
                            this_val = &this_copy;
                            end_rev = 1;
                        }
                        for (UINT k = start_rev; k > end_rev; k--) {
                            VARIANT v; tt_VariantInit(&v);
                            tt_VariantCopy(&v, &pdp->rgvarg[k - 1]);
                            args.push_back(v);
                        }
                    } else if (builtin_id_ == JSB_EVAL) {
                        return E_INVALIDARG;
                    }
                }
                HRESULT hr = call_with_this(this_val, args, pvarRes, pspCaller, true);
                for (auto &a : args) tt_VariantClear(&a);
                tt_VariantClear(&this_copy);
                return hr;
            }
            if (wFlags & DISPATCH_PROPERTYGET_) {
                if (!pvarRes) return S_OK;
                if (kind_ == u"Date") {
                    pvarRes->vt = VT_BSTR;
                    pvarRes->bstrVal = alloc_bstr(u"Thu Dec 10 2026 00:00:00 UTC");
                    return S_OK;
                }
                if (get_prim(pvarRes)) return S_OK;
                VARIANT self_v; tt_VariantInit(&self_v);
                self_v.vt = VT_DISPATCH; self_v.pdispVal = static_cast<IDispatch *>(this);
                VARIANT fn;
                tt_VariantInit(&fn);
                if (get_member(u"valueOf", &fn) && fn.vt == VT_DISPATCH && fn.pdispVal) {
                    void *raw = nullptr;
                    HRESULT hr = E_FAIL;
                    if (SUCCEEDED(fn.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                        auto *sd = static_cast<ScriptDispatchObj *>(raw);
                        if (sd->builtin_id() != JSB_OBJ_VALUEOF)
                            hr = sd->call_with_this(&self_v, {}, pvarRes, nullptr, true);
                        sd->Release();
                    } else {
                        DISPPARAMS dp0 = {};
                        hr = fn.pdispVal->Invoke(0, IID_NULL_, lcid, DISPATCH_METHOD_, &dp0, pvarRes, pei, nullptr);
                    }
                    tt_VariantClear(&fn);
                    if (SUCCEEDED(hr) && pvarRes->vt != VT_EMPTY && pvarRes->vt != VT_DISPATCH) return S_OK;
                    tt_VariantClear(pvarRes);
                } else {
                    tt_VariantClear(&fn);
                }
                if (get_member(u"toString", &fn) && fn.vt == VT_DISPATCH && fn.pdispVal) {
                    void *raw = nullptr;
                    HRESULT hr = E_FAIL;
                    if (SUCCEEDED(fn.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                        auto *sd = static_cast<ScriptDispatchObj *>(raw);
                        hr = sd->call_with_this(&self_v, {}, pvarRes, nullptr, true);
                        sd->Release();
                    } else {
                        DISPPARAMS dp0 = {};
                        hr = fn.pdispVal->Invoke(0, IID_NULL_, lcid, DISPATCH_METHOD_, &dp0, pvarRes, pei, nullptr);
                    }
                    tt_VariantClear(&fn);
                    if (SUCCEEDED(hr) && pvarRes->vt != VT_EMPTY) return S_OK;
                    tt_VariantClear(pvarRes);
                } else {
                    tt_VariantClear(&fn);
                }
                pvarRes->vt = VT_BSTR;
                pvarRes->bstrVal = alloc_bstr(u"[object Object]");
                return S_OK;
            }
            return S_OK;
        }

        if (wFlags & (DISPATCH_PROPERTYPUT_ | DISPATCH_PROPERTYPUTREF_)) {
            if (!pdp || !tt_mem_readable(pdp, sizeof(DISPPARAMS)) || pdp->cArgs < 1 || !pdp->rgvarg ||
                !tt_mem_readable(pdp->rgvarg, sizeof(VARIANT)))
                return DISP_E_BADPARAMCOUNT_;
            VARIANT copy;
            tt_VariantInit(&copy);
            HRESULT hr = tt_VariantCopy(&copy, &pdp->rgvarg[0]);
            if (hr < 0) return hr;
            VarBox vb = adopt_var(copy);
            VarBox old;
            bool found = false;
            pthread_mutex_lock(&mu_);
            int idx = find_id_locked(id);
            if (idx >= 0) {
                old.swap(props_[(size_t)idx].val);
                props_[(size_t)idx].val = std::move(vb);
                found = true;
            }
            pthread_mutex_unlock(&mu_);
            return found ? S_OK : DISP_E_MEMBERNOTFOUND;
        }

        VarBox vb;
        bool is_func = false;
        pthread_mutex_lock(&mu_);
        int idx = find_id_locked(id);
        if (idx >= 0) {
            vb = props_[(size_t)idx].val;
            is_func = props_[(size_t)idx].is_func;
        }
        pthread_mutex_unlock(&mu_);
        if (!vb) return DISP_E_MEMBERNOTFOUND;

        if (pdp && !tt_mem_readable(pdp, sizeof(DISPPARAMS))) return E_INVALIDARG;
        DISPPARAMS dp0 = {};
        DISPPARAMS *use_dp = pdp ? pdp : &dp0;
        if ((wFlags & DISPATCH_METHOD_) && (!(wFlags & DISPATCH_PROPERTYGET_) || is_func || use_dp->cArgs > 0)) {
            if (vb->v.vt == VT_DISPATCH && vb->v.pdispVal && probe_com_vtable(vb->v.pdispVal, 7)) {
                void *raw = nullptr;
                if (SUCCEEDED(vb->v.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                    auto *sd = static_cast<ScriptDispatchObj *>(raw);
                    HRESULT hr = sd->InvokeEx(0, lcid, DISPATCH_METHOD_, use_dp, pvarRes, pei, pspCaller);
                    sd->Release();
                    return hr;
                }
                std::vector<VARIANT> fwd_args;
                VARIANT this_v;
                tt_VariantInit(&this_v);
                this_v.vt = VT_DISPATCH;
                this_v.pdispVal = static_cast<IDispatch *>(this);
                if (use_dp->cArgs > 0 && use_dp->rgvarg) {
                    size_t abytes = 0;
                    if (tt::checked_mul((size_t)use_dp->cArgs, sizeof(VARIANT), &abytes) &&
                        tt_mem_readable(use_dp->rgvarg, abytes)) {
                        UINT end_rev = 0;
                        if (use_dp->cNamedArgs > 0 && use_dp->rgdispidNamedArgs &&
                            tt_mem_readable(use_dp->rgdispidNamedArgs, sizeof(DISPID)) &&
                            use_dp->rgdispidNamedArgs[0] == -613 /* DISPID_THIS */) {
                            this_v = use_dp->rgvarg[0];
                            end_rev = 1;
                        }
                        for (UINT k = use_dp->cArgs; k > end_rev; k--)
                            fwd_args.push_back(use_dp->rgvarg[k - 1]);
                    }
                }
                return script_call_external_disp(state_, vb->v.pdispVal, &this_v, fwd_args,
                                                 DISPATCH_METHOD_, pvarRes, pspCaller, lcid, pei);
            }
            return S_OK;
        }
        if (pvarRes) {
            HRESULT hr = tt_VariantCopy(pvarRes, &vb->v);
            if (hr < 0) return hr;
        }
        return S_OK;
    }

    HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) override
    {
        std::u16string nm;
        if (!safe_read_wstr(bstrName, &nm, false)) return E_INVALIDARG;
        bool ci = ((grfdex & 0x8u /* fdexNameCaseInsensitive */) != 0) || is_vbs();
        VarBox old;
        pthread_mutex_lock(&mu_);
        int idx = find_prop_locked(nm, ci);
        if (idx >= 0) {
            old.swap(props_[(size_t)idx].val);
            props_[(size_t)idx].deleted = true;
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI DeleteMemberByDispID(DISPID id) override
    {
        VarBox old;
        pthread_mutex_lock(&mu_);
        int idx = find_id_locked(id);
        if (idx >= 0) {
            old.swap(props_[(size_t)idx].val);
            props_[(size_t)idx].deleted = true;
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetMemberProperties(DISPID id, DWORD, DWORD *pgrfdex) override
    {
        if (!pgrfdex || !tt_mem_writable(pgrfdex, sizeof(DWORD))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        int idx = find_id_locked(id);
        pthread_mutex_unlock(&mu_);
        if (idx < 0) return DISP_E_MEMBERNOTFOUND;
        *pgrfdex = 0x1F;
        return S_OK;
    }
    HRESULT WINAPI GetMemberName(DISPID id, BSTR *pbstrName) override
    {
        if (!pbstrName || !tt_mem_writable(pbstrName, sizeof(BSTR))) return E_POINTER;
        *pbstrName = nullptr;
        std::u16string nm;
        bool found = false;
        pthread_mutex_lock(&mu_);
        int idx = find_id_locked(id);
        if (idx >= 0) { nm = props_[(size_t)idx].name; found = true; }
        pthread_mutex_unlock(&mu_);
        if (!found) return DISP_E_MEMBERNOTFOUND;
        *pbstrName = alloc_bstr(nm);
        return *pbstrName ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetNextDispID(DWORD, DISPID id, DISPID *pid) override
    {
        if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
        *pid = -1;
        pthread_mutex_lock(&mu_);
        bool take_next = (id == -1 /* DISPID_STARTENUM */);
        for (const auto &pr : props_) {
            if (pr.deleted) continue;
            if (take_next) { *pid = pr.id; pthread_mutex_unlock(&mu_); return S_OK; }
            if (pr.id == id) take_next = true;
        }
        pthread_mutex_unlock(&mu_);
        return S_FALSE;
    }
    HRESULT WINAPI GetNameSpaceParent(IUnknown **ppunk) override
    {
        if (!ppunk || !tt_mem_writable(ppunk, sizeof(void *))) return E_POINTER;
        *ppunk = nullptr;
        return E_NOTIMPL;
    }
};

using EmptyDispatchObj = ScriptDispatchObj;

static HRESULT script_call_external_disp(const std::shared_ptr<ScriptRuntimeState> &st,
                                         IDispatch *disp, const VARIANT *this_val,
                                         const std::vector<VARIANT> &args, WORD wFlags,
                                         VARIANT *out, IServiceProvider_ *ext_sp,
                                         LCID lcid, EXCEPINFO *ext_ei)
{
    if (!disp || !probe_com_vtable(disp, 7)) return E_FAIL;
    VARIANT tmp_res;
    tt_VariantInit(&tmp_res);
    VARIANT *res_p = out ? out : &tmp_res;
    EXCEPINFO local_ei = {};
    EXCEPINFO *use_ei = ext_ei ? ext_ei : &local_ei;

    HRESULT hr = E_FAIL;
    IDispatchEx_ *dex = nullptr;
    if (SUCCEEDED(disp->QueryInterface(IID_IDispatchEx_, (void **)&dex)) && dex && probe_com_vtable(dex, 9)) {
        ComBox<ScriptDispatchObj> gs;
        IDispatch *this_disp = nullptr;
        if (this_val && this_val->vt == VT_DISPATCH && this_val->pdispVal) {
            this_disp = this_val->pdispVal;
        } else if (st) {
            pthread_mutex_lock(&st->mu);
            gs = st->global_scope.lock();
            pthread_mutex_unlock(&st->mu);
            if (gs) this_disp = static_cast<IDispatch *>(gs->ptr);
        }
        std::vector<VARIANT> rev;
        rev.reserve(args.size() + 1);
        DISPID named = -613; /* DISPID_THIS */
        DISPPARAMS dp = {};
        if (this_disp) {
            VARIANT tv;
            tt_VariantInit(&tv);
            tv.vt = VT_DISPATCH;
            tv.pdispVal = this_disp;
            rev.push_back(tv);
            for (size_t i = 0; i < args.size(); i++) rev.push_back(args[args.size() - 1 - i]);
            dp.rgvarg = rev.data();
            dp.cArgs = (UINT)rev.size();
            dp.rgdispidNamedArgs = &named;
            dp.cNamedArgs = 1;
        } else {
            for (size_t i = 0; i < args.size(); i++) rev.push_back(args[args.size() - 1 - i]);
            dp.rgvarg = rev.empty() ? nullptr : rev.data();
            dp.cArgs = (UINT)rev.size();
        }
        ScriptCallerSP *owned_sp = nullptr;
        IServiceProvider_ *use_sp = ext_sp;
        if (!use_sp) {
            owned_sp = new (std::nothrow) ScriptCallerSP(st, g_script_has_caller, g_script_ext_caller);
            use_sp = owned_sp;
        }
        hr = dex->InvokeEx(0, lcid, wFlags, &dp, res_p, use_ei, use_sp);
        if (owned_sp) owned_sp->Release();
        dex->Release();
    } else {
        if (dex && probe_com_ptr(dex)) dex->Release();
        std::vector<VARIANT> rev(args.size());
        for (size_t i = 0; i < args.size(); i++) rev[i] = args[args.size() - 1 - i];
        DISPPARAMS dp = {};
        dp.rgvarg = rev.empty() ? nullptr : rev.data();
        dp.cArgs = (UINT)rev.size();
        UINT arg_err = 0;
        hr = disp->Invoke(0, IID_NULL_, lcid, wFlags, &dp, res_p, use_ei, &arg_err);
    }

    if (!ext_ei) {
        if (local_ei.bstrSource) tt_SysFreeString(local_ei.bstrSource);
        if (local_ei.bstrDescription) tt_SysFreeString(local_ei.bstrDescription);
        if (local_ei.bstrHelpFile) tt_SysFreeString(local_ei.bstrHelpFile);
    }
    if (!out) tt_VariantClear(&tmp_res);
    return hr;
}

/* --- Lightweight JScript / VBScript expression & statement evaluator --- */

static inline std::u16string script_trim(const std::u16string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
    return s.substr(a, b - a);
}

static inline bool script_is_ident_start(char16_t c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c == '$';
}
static inline bool script_is_ident_char(char16_t c)
{
    return script_is_ident_start(c) || (c >= '0' && c <= '9');
}

static void script_split_top(const std::u16string &s, char16_t sep, std::vector<std::u16string> &out, bool vbs = false)
{
    int par = 0, brk = 0, brc = 0;
    char16_t q = 0;
    size_t start = 0;
    for (size_t i = 0; i < s.size(); i++) {
        char16_t c = s[i];
        if (q) {
            if (vbs) {
                if (c == '"') {
                    if (i + 1 < s.size() && s[i + 1] == '"') { i++; continue; }
                    q = 0;
                }
            } else {
                if (c == '\\' && i + 1 < s.size()) { i++; continue; }
                if (c == q) q = 0;
            }
            continue;
        }
        if (c == '"' || (!vbs && c == '\'')) { q = c; continue; }
        if (c == '(') par++;
        else if (c == ')' && par > 0) par--;
        else if (!vbs && c == '[') brk++;
        else if (!vbs && c == ']' && brk > 0) brk--;
        else if (!vbs && c == '{') brc++;
        else if (!vbs && c == '}' && brc > 0) brc--;
        else if (c == sep && par == 0 && brk == 0 && brc == 0) {
            out.push_back(s.substr(start, i - start));
            start = i + 1;
        }
    }
    out.push_back(s.substr(start));
}

static DWORD script_host_grfdex(const std::shared_ptr<ScriptRuntimeState> &st, DWORD base)
{
    uint32_t iv = st ? __atomic_load_n(&st->invoke_version, __ATOMIC_ACQUIRE) : 0u;
    return base | ((iv & 0xFu) << 28);
}

static HRESULT script_raise_error(const std::shared_ptr<ScriptRuntimeState> &st, HRESULT scode,
                                  const std::u16string &src, bool has_src,
                                  const std::u16string &desc, bool has_desc,
                                  const std::u16string &help_file, DWORD help_ctx)
{
    ComBox<IActiveScriptSite_> site_ref;
    bool resume_next = false;
    bool outer_resume = false;
    if (st) {
        pthread_mutex_lock(&st->mu);
        if (st->is_vbscript) {
            uint32_t u = (uint32_t)scode;
            st->err_number = ((u & 0xFFFF0000u) == 0x800A0000u) ? (LONG)(u & 0xFFFFu) : (LONG)scode;
            st->err_source = has_src ? src : u"";
            st->err_desc = has_desc ? desc : u"";
            st->err_help = help_file;
            st->err_help_ctx = help_ctx;
            resume_next = st->on_error_resume_next;
            outer_resume = (st->resume_next_depth > 0);
        }
        site_ref = st->site;
        pthread_mutex_unlock(&st->mu);
    }
    if (resume_next) return S_OK;
    if (outer_resume) return scode;
    if (site_ref) {
        auto *err = new (std::nothrow) ActiveScriptErrorObj(scode, src, has_src, desc, has_desc, help_file, help_ctx);
        if (err) {
            site_ref->ptr->OnScriptError(static_cast<IUnknown *>(err));
            err->Release();
        }
    }
    return scode;
}

static HRESULT script_invoke_host_global(const std::shared_ptr<ScriptRuntimeState> &st,
                                         const std::u16string &name,
                                         const std::vector<VARIANT> &args,
                                         VARIANT *out, bool *found)
{
    *found = false;
    if (!st) return S_OK;
    ComBox<IActiveScriptSite_> site_ref;
    std::vector<ScriptNamedItem> items;
    pthread_mutex_lock(&st->mu);
    site_ref = st->site;
    items = st->named_items;
    pthread_mutex_unlock(&st->mu);
    if (!site_ref) return S_OK;

    for (const auto &it : items) {
        if (!(it.flags & 0x8u /* SCRIPTITEM_GLOBALMEMBERS */)) continue;
        IUnknown *unk = nullptr;
        if (it.unk) {
            unk = it.unk->ptr;
            unk->AddRef();
        } else if (FAILED(site_ref->ptr->GetItemInfo(reinterpret_cast<const WCHAR *>(it.name.c_str()),
                                                     1u /* SCRIPTINFO_IUNKNOWN */, &unk, nullptr)) ||
                   !unk || !probe_com_ptr(unk)) {
            continue;
        }
        IDispatchEx_ *dex = nullptr;
        IDispatch *disp = nullptr;
        if (FAILED(unk->QueryInterface(IID_IDispatchEx_, (void **)&dex)) || !dex || !probe_com_vtable(dex, 9)) {
            if (dex && probe_com_ptr(dex)) dex->Release();
            dex = nullptr;
            if (FAILED(unk->QueryInterface(IID_IDispatch_, (void **)&disp)) || !disp || !probe_com_vtable(disp, 7)) {
                if (disp && probe_com_ptr(disp)) disp->Release();
                unk->Release();
                continue;
            }
        }
        unk->Release();

        DISPID id = -1;
        HRESULT id_hr = E_FAIL;
        if (dex) {
            BSTR bname = alloc_bstr(name);
            if (bname) {
                DWORD grfdex = script_host_grfdex(st, st->is_vbscript ? 0x8u /* fdexNameCaseInsensitive */ : 0x1u /* fdexNameCaseSensitive */);
                id_hr = dex->GetDispID(bname, grfdex, &id);
                tt_SysFreeString(bname);
            }
        } else {
            WCHAR *wname = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(name.c_str()));
            id_hr = disp->GetIDsOfNames(IID_NULL_, &wname, 1, 0, &id);
        }
        if (FAILED(id_hr)) {
            if (dex) dex->Release();
            if (disp) disp->Release();
            continue;
        }

        *found = true;
        std::vector<VARIANT> rev(args.size());
        for (size_t i = 0; i < args.size(); i++) rev[i] = args[args.size() - 1 - i];
        DISPPARAMS dp = {};
        dp.rgvarg = rev.empty() ? nullptr : rev.data();
        dp.cArgs = (UINT)rev.size();
        EXCEPINFO ei = {};
        HRESULT hr = S_OK;
        WORD call_flags = out ? (DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_) : DISPATCH_METHOD_;
        if (dex) {
            auto *sp = new (std::nothrow) ScriptCallerSP(st, g_script_has_caller, g_script_ext_caller);
            if (!sp) {
                dex->Release();
                return E_OUTOFMEMORY;
            }
            hr = dex->InvokeEx(id, 0, call_flags, &dp, out, &ei, sp);
            sp->Release();
            dex->Release();
        } else {
            hr = disp->Invoke(id, IID_NULL_, 0, call_flags, &dp, out, &ei, nullptr);
            disp->Release();
        }
        if (hr == DISP_E_EXCEPTION_) {
            HRESULT sc = ei.scode ? ei.scode : E_FAIL;
            std::u16string s_src, s_desc, s_help;
            bool has_src = ei.bstrSource != nullptr;
            bool has_desc = ei.bstrDescription != nullptr;
            if (has_src) safe_read_wstr(ei.bstrSource, &s_src, true);
            if (has_desc) safe_read_wstr(ei.bstrDescription, &s_desc, true);
            if (ei.bstrHelpFile) safe_read_wstr(ei.bstrHelpFile, &s_help, true);
            if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
            if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
            if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
            if (st->is_vbscript && !has_desc && sc == E_NOINTERFACE) {
                sc = (HRESULT)0x800A01AEu /* MAKE_VBSERROR(430) */;
                s_desc = u"Class doesn't support Automation";
                has_desc = true;
                if (!has_src) { s_src = u"Microsoft VBScript runtime error"; has_src = true; }
            }
            return script_raise_error(st, sc, s_src, has_src, s_desc, has_desc, s_help, ei.dwHelpContext);
        }
        if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
        if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
        if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
        return hr;
    }
    return S_OK;
}

static HRESULT script_put_host_global(const std::shared_ptr<ScriptRuntimeState> &st,
                                      const std::u16string &name,
                                      VARIANT &val, bool is_putref, bool *found,
                                      const std::vector<VARIANT> *idx_args = nullptr)
{
    *found = false;
    if (!st) return S_OK;
    ComBox<IActiveScriptSite_> site_ref;
    std::vector<ScriptNamedItem> items;
    pthread_mutex_lock(&st->mu);
    site_ref = st->site;
    items = st->named_items;
    pthread_mutex_unlock(&st->mu);
    if (!site_ref) return S_OK;

    WORD put_flag = is_putref ? DISPATCH_PROPERTYPUTREF_ : DISPATCH_PROPERTYPUT_;
    for (const auto &it : items) {
        if (!(it.flags & 0x8u /* SCRIPTITEM_GLOBALMEMBERS */)) continue;
        IUnknown *unk = nullptr;
        if (it.unk) {
            unk = it.unk->ptr;
            unk->AddRef();
        } else if (FAILED(site_ref->ptr->GetItemInfo(reinterpret_cast<const WCHAR *>(it.name.c_str()),
                                                     1u /* SCRIPTINFO_IUNKNOWN */, &unk, nullptr)) ||
                   !unk || !probe_com_ptr(unk)) {
            continue;
        }
        IDispatchEx_ *dex = nullptr;
        IDispatch *disp = nullptr;
        if (FAILED(unk->QueryInterface(IID_IDispatchEx_, (void **)&dex)) || !dex || !probe_com_vtable(dex, 9)) {
            if (dex && probe_com_ptr(dex)) dex->Release();
            dex = nullptr;
            if (FAILED(unk->QueryInterface(IID_IDispatch_, (void **)&disp)) || !disp || !probe_com_vtable(disp, 7)) {
                if (disp && probe_com_ptr(disp)) disp->Release();
                unk->Release();
                continue;
            }
        }
        unk->Release();

        DISPID id = -1;
        HRESULT id_hr = E_FAIL;
        if (dex) {
            BSTR bname = alloc_bstr(name);
            if (bname) {
                DWORD grfdex = script_host_grfdex(st, st->is_vbscript ? 0x8u /* fdexNameCaseInsensitive */ : 0x1u /* fdexNameCaseSensitive */);
                id_hr = dex->GetDispID(bname, grfdex, &id);
                tt_SysFreeString(bname);
            }
        } else {
            WCHAR *wname = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(name.c_str()));
            id_hr = disp->GetIDsOfNames(IID_NULL_, &wname, 1, 0, &id);
        }
        if (FAILED(id_hr)) {
            if (dex) dex->Release();
            if (disp) disp->Release();
            continue;
        }

        *found = true;
        DISPID putid = -3 /* DISPID_PROPERTYPUT */;
        std::vector<VARIANT> vargs;
        vargs.reserve(1 + (idx_args ? idx_args->size() : 0));
        vargs.push_back(val);
        if (idx_args) {
            for (size_t k = idx_args->size(); k > 0; k--) vargs.push_back((*idx_args)[k - 1]);
        }
        DISPPARAMS dp = {};
        dp.rgvarg = vargs.data();
        dp.cArgs = (UINT)vargs.size();
        dp.rgdispidNamedArgs = &putid;
        dp.cNamedArgs = 1;
        EXCEPINFO ei = {};
        HRESULT hr = S_OK;
        if (dex) {
            auto *sp = new (std::nothrow) ScriptCallerSP(st, g_script_has_caller, g_script_ext_caller);
            if (!sp) { dex->Release(); return E_OUTOFMEMORY; }
            hr = dex->InvokeEx(id, 0, put_flag, &dp, nullptr, &ei, sp);
            sp->Release();
            dex->Release();
        } else {
            hr = disp->Invoke(id, IID_NULL_, 0, put_flag, &dp, nullptr, &ei, nullptr);
            disp->Release();
        }
        if (hr == DISP_E_EXCEPTION_) {
            HRESULT sc = ei.scode ? ei.scode : E_FAIL;
            std::u16string s_src, s_desc, s_help;
            bool has_src = ei.bstrSource != nullptr;
            bool has_desc = ei.bstrDescription != nullptr;
            if (has_src) safe_read_wstr(ei.bstrSource, &s_src, true);
            if (has_desc) safe_read_wstr(ei.bstrDescription, &s_desc, true);
            if (ei.bstrHelpFile) safe_read_wstr(ei.bstrHelpFile, &s_help, true);
            if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
            if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
            if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
            return script_raise_error(st, sc, s_src, has_src, s_desc, has_desc, s_help, ei.dwHelpContext);
        }
        if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
        if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
        if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
        return hr;
    }
    return S_OK;
}

static bool script_get_host_ident(const std::shared_ptr<ScriptRuntimeState> &st,
                                  const std::u16string &name, VARIANT *out)
{
    if (!st || !out) return false;
    ComBox<IActiveScriptSite_> site_ref;
    std::vector<ScriptNamedItem> items;
    pthread_mutex_lock(&st->mu);
    site_ref = st->site;
    items = st->named_items;
    pthread_mutex_unlock(&st->mu);
    if (!site_ref) return false;

    for (const auto &it : items) {
        bool nm_eq = st->is_vbscript ? script_ieq(it.name, name) : (it.name == name);
        if (nm_eq) {
            IUnknown *unk = nullptr;
            if (it.unk) { unk = it.unk->ptr; unk->AddRef(); }
            else if (FAILED(site_ref->ptr->GetItemInfo(reinterpret_cast<const WCHAR *>(it.name.c_str()),
                                                         1u /* SCRIPTINFO_IUNKNOWN */, &unk, nullptr)) ||
                     !unk || !probe_com_ptr(unk)) continue;
            IDispatch *disp = nullptr;
            if (SUCCEEDED(unk->QueryInterface(IID_IDispatch_, (void **)&disp)) && disp) {
                out->vt = VT_DISPATCH;
                out->pdispVal = disp;
                unk->Release();
                return true;
            }
            unk->Release();
        }
    }
    for (const auto &it : items) {
        if (!(it.flags & 0x8u /* SCRIPTITEM_GLOBALMEMBERS */)) continue;
        IUnknown *unk = nullptr;
        if (it.unk) { unk = it.unk->ptr; unk->AddRef(); }
        else if (FAILED(site_ref->ptr->GetItemInfo(reinterpret_cast<const WCHAR *>(it.name.c_str()),
                                                     1u /* SCRIPTINFO_IUNKNOWN */, &unk, nullptr)) ||
                 !unk || !probe_com_ptr(unk)) continue;
        IDispatchEx_ *dex = nullptr;
        IDispatch *disp = nullptr;
        if (FAILED(unk->QueryInterface(IID_IDispatchEx_, (void **)&dex)) || !dex || !probe_com_vtable(dex, 9)) {
            if (dex && probe_com_ptr(dex)) dex->Release();
            dex = nullptr;
            if (FAILED(unk->QueryInterface(IID_IDispatch_, (void **)&disp)) || !disp || !probe_com_vtable(disp, 7)) {
                if (disp && probe_com_ptr(disp)) disp->Release();
                unk->Release();
                continue;
            }
        }
        unk->Release();
        DISPID id = -1;
        HRESULT id_hr = E_FAIL;
        if (dex) {
            BSTR bname = alloc_bstr(name);
            if (bname) {
                DWORD grfdex = script_host_grfdex(st, st->is_vbscript ? 0x8u : 0x1u);
                id_hr = dex->GetDispID(bname, grfdex, &id);
                tt_SysFreeString(bname);
            }
        } else {
            WCHAR *wname = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(name.c_str()));
            id_hr = disp->GetIDsOfNames(IID_NULL_, &wname, 1, 0, &id);
        }
        if (FAILED(id_hr)) {
            if (dex) dex->Release();
            if (disp) disp->Release();
            continue;
        }
        DISPPARAMS dp = {};
        EXCEPINFO ei = {};
        HRESULT hr = S_OK;
        WORD get_flags = st->is_vbscript ? (DISPATCH_PROPERTYGET_ | DISPATCH_METHOD_) : DISPATCH_PROPERTYGET_;
        if (dex) {
            auto *sp = new (std::nothrow) ScriptCallerSP(st, g_script_has_caller, g_script_ext_caller);
            if (!sp) { dex->Release(); return false; }
            hr = dex->InvokeEx(id, 0, get_flags, &dp, out, &ei, sp);
            sp->Release();
            dex->Release();
        } else {
            hr = disp->Invoke(id, IID_NULL_, 0, get_flags, &dp, out, &ei, nullptr);
            disp->Release();
        }
        if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
        if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
        if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
        if (SUCCEEDED(hr)) return true;
        tt_VariantClear(out);
    }
    return false;
}

static bool script_extract_fn_meta(const VARIANT &v, bool *is_func, bool *is_native, std::vector<std::u16string> *params)
{
    *is_func = false;
    *is_native = false;
    params->clear();
    if (v.vt != VT_DISPATCH || !v.pdispVal) return false;
    void *raw = nullptr;
    if (SUCCEEDED(v.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
        auto *sd = static_cast<ScriptDispatchObj *>(raw);
        if (sd->is_script_func()) {
            *is_func = true;
            *is_native = sd->is_builtin_native();
            *params = sd->proc_params_copy();
        }
        sd->Release();
        return *is_func;
    }
    return false;
}

static bool script_is_numeric_vt(VARTYPE vt)
{
    switch (vt) {
    case VT_I1: case VT_I2: case VT_I4: case VT_I8:
    case VT_UI1: case VT_UI2: case VT_UI4: case VT_UI8:
    case VT_INT: case VT_UINT: case VT_R4: case VT_R8:
    case VT_CY: case VT_DATE:
        return true;
    default: return false;
    }
}

static bool script_to_primitive(const VARIANT &v, VARIANT *out, int depth = 0)
{
    tt_VariantInit(out);
    if (v.vt != VT_DISPATCH || !v.pdispVal || depth > 4) {
        return tt_VariantCopy(out, &v) >= 0;
    }
    if (!probe_com_vtable(v.pdispVal, 7)) return false;
    DISPPARAMS dp = {};
    VARIANT res; tt_VariantInit(&res);
    HRESULT hr = v.pdispVal->Invoke(0, IID_NULL_, 0, DISPATCH_PROPERTYGET_, &dp, &res, nullptr, nullptr);
    if (SUCCEEDED(hr) && res.vt != VT_DISPATCH) {
        *out = res;
        return true;
    }
    tt_VariantClear(&res);
    return false;
}

static std::u16string script_to_string(const VARIANT &v, bool vbs, int depth = 0)
{
    if (depth > 4) return u"";
    switch (v.vt) {
    case VT_EMPTY: return vbs ? u"" : u"undefined";
    case VT_NULL:  return vbs ? u"" : u"null";
    case VT_BOOL:  return v.boolVal ? (vbs ? u"True" : u"true") : (vbs ? u"False" : u"false");
    case VT_BSTR: {
        std::u16string s;
        if (v.bstrVal) safe_read_wstr(v.bstrVal, &s, true);
        return s;
    }
    case VT_I1: case VT_I2: case VT_I4: case VT_I8: case VT_INT: {
        long long x = (v.vt == VT_I1) ? v.cVal : (v.vt == VT_I2) ? v.iVal :
                      (v.vt == VT_I4) ? v.lVal : (v.vt == VT_I8) ? v.llVal : v.intVal;
        char buf[64]; snprintf(buf, sizeof buf, "%lld", x);
        return ascii_to_u16(buf);
    }
    case VT_UI1: case VT_UI2: case VT_UI4: case VT_UI8: case VT_UINT: {
        unsigned long long x = (v.vt == VT_UI1) ? v.bVal : (v.vt == VT_UI2) ? v.uiVal :
                               (v.vt == VT_UI4) ? v.ulVal : (v.vt == VT_UI8) ? v.ullVal : v.uintVal;
        char buf[64]; snprintf(buf, sizeof buf, "%llu", x);
        return ascii_to_u16(buf);
    }
    case VT_R4: case VT_R8: {
        double d = (v.vt == VT_R4) ? (double)v.fltVal : v.dblVal;
        if (std::isnan(d)) return u"NaN";
        if (std::isinf(d)) return std::signbit(d) ? u"-Infinity" : u"Infinity";
        if (d == 0.0) return u"0";
        if (fabs(d) < 1e15 && floor(d) == d) {
            char buf[64]; snprintf(buf, sizeof buf, "%.0f", d);
            return ascii_to_u16(buf);
        }
        char buf[64]; snprintf(buf, sizeof buf, "%.15g", d);
        return ascii_to_u16(buf);
    }
    case VT_CY: {
        double d = (double)v.cyVal.int64 / 10000.0;
        char buf[64]; snprintf(buf, sizeof buf, "%.15g", d);
        return ascii_to_u16(buf);
    }
    case VT_DATE: {
        auto vct = lookup_fn<HRESULT (WINAPI *)(VARIANT *, const VARIANT *, USHORT, VARTYPE)>("oleaut32", "VariantChangeType");
        if (vct) {
            VARIANT s; tt_VariantInit(&s);
            if (SUCCEEDED(vct(&s, &v, 0, VT_BSTR)) && s.vt == VT_BSTR) {
                std::u16string r;
                if (s.bstrVal) safe_read_wstr(s.bstrVal, &r, true);
                tt_VariantClear(&s);
                return r;
            }
            tt_VariantClear(&s);
        }
        return u"";
    }
    case VT_DISPATCH: {
        if (!v.pdispVal) return vbs ? u"" : u"null";
        VARIANT pr;
        if (script_to_primitive(v, &pr, depth + 1)) {
            std::u16string r = script_to_string(pr, vbs, depth + 1);
            tt_VariantClear(&pr);
            return r;
        }
        return vbs ? u"" : u"[object Object]";
    }
    default: return u"";
    }
}

static bool script_to_number(const VARIANT &v, double *out, bool vbs, int depth = 0)
{
    if (depth > 4) { *out = NAN; return false; }
    switch (v.vt) {
    case VT_EMPTY: *out = vbs ? 0.0 : NAN; return true;
    case VT_NULL:  *out = 0.0; return true;
    case VT_BOOL:  *out = v.boolVal ? (vbs ? -1.0 : 1.0) : 0.0; return true;
    case VT_I1:    *out = (double)v.cVal; return true;
    case VT_I2:    *out = (double)v.iVal; return true;
    case VT_I4:    *out = (double)v.lVal; return true;
    case VT_I8:    *out = (double)v.llVal; return true;
    case VT_UI1:   *out = (double)v.bVal; return true;
    case VT_UI2:   *out = (double)v.uiVal; return true;
    case VT_UI4:   *out = (double)v.ulVal; return true;
    case VT_UI8:   *out = (double)v.ullVal; return true;
    case VT_INT:   *out = (double)v.intVal; return true;
    case VT_UINT:  *out = (double)v.uintVal; return true;
    case VT_R4:    *out = (double)v.fltVal; return true;
    case VT_R8:    *out = v.dblVal; return true;
    case VT_DATE:  *out = v.date; return true;
    case VT_CY:    *out = (double)v.cyVal.int64 / 10000.0; return true;
    case VT_BSTR: {
        std::u16string us;
        if (v.bstrVal) safe_read_wstr(v.bstrVal, &us, true);
        std::string s = u16_to_utf8(script_trim(us));
        if (s.empty()) { *out = vbs ? NAN : 0.0; return !vbs; }
        if (!vbs) {
            if (s == "Infinity" || s == "+Infinity") { *out = INFINITY; return true; }
            if (s == "-Infinity") { *out = -INFINITY; return true; }
            if (s.size() >= 3 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
                double acc = 0.0;
                for (size_t i = 2; i < s.size(); i++) {
                    char c = s[i];
                    int d = (c >= '0' && c <= '9') ? (c - '0') : (c >= 'a' && c <= 'f') ? (c - 'a' + 10) :
                            (c >= 'A' && c <= 'F') ? (c - 'A' + 10) : -1;
                    if (d < 0) { *out = NAN; return true; }
                    acc = acc * 16.0 + d;
                }
                *out = acc;
                return true;
            }
        }
        char *end = nullptr;
        double d = strtod(s.c_str(), &end);
        if (end && *end == 0 && end != s.c_str()) { *out = d; return true; }
        *out = NAN;
        return !vbs;
    }
    case VT_DISPATCH: {
        if (!v.pdispVal) { *out = 0.0; return true; }
        VARIANT pr;
        if (script_to_primitive(v, &pr, depth + 1)) {
            bool ok = script_to_number(pr, out, vbs, depth + 1);
            tt_VariantClear(&pr);
            return ok;
        }
        *out = NAN;
        return !vbs;
    }
    default: *out = NAN; return false;
    }
}

static bool script_to_bool(const VARIANT &v, bool vbs)
{
    switch (v.vt) {
    case VT_EMPTY: case VT_NULL: return false;
    case VT_BOOL: return v.boolVal != VARIANT_FALSE;
    case VT_BSTR: {
        std::u16string s;
        if (v.bstrVal) safe_read_wstr(v.bstrVal, &s, true);
        if (!vbs) return !s.empty();
        std::u16string ts = script_trim(s);
        if (script_ieq(ts, u"true")) return true;
        if (script_ieq(ts, u"false")) return false;
        double d = 0.0;
        return script_to_number(v, &d, true) && d != 0.0 && !std::isnan(d);
    }
    case VT_DISPATCH: return v.pdispVal != nullptr;
    case VT_ARRAY: default: {
        if (v.vt & VT_ARRAY) return true;
        double d = 0.0;
        if (script_to_number(v, &d, vbs)) return d != 0.0 && !std::isnan(d);
        return false;
    }
    }
}

static int32_t script_to_int32(double d)
{
    if (!std::isfinite(d) || d == 0.0) return 0;
    double t = std::fmod(std::trunc(d), 4294967296.0);
    if (t < 0.0) t += 4294967296.0;
    uint32_t u = (uint32_t)t;
    return (int32_t)u;
}

static uint32_t script_to_uint32(double d)
{
    return (uint32_t)script_to_int32(d);
}

static LONG script_double_to_long(double d)
{
    if (!std::isfinite(d)) return 0;
    double tr = std::trunc(d);
    if (tr <= (double)INT32_MIN) return INT32_MIN;
    if (tr >= (double)INT32_MAX) return INT32_MAX;
    return (LONG)tr;
}

static bool script_sa_is_variant(SAFEARRAY *psa, UINT want_dims)
{
    if (!psa || !tt_mem_readable(psa, sizeof(SAFEARRAY))) return false;
    if (want_dims && psa->cDims != (USHORT)want_dims) return false;
    return (psa->fFeatures & 0x0800u /* FADF_VARIANT */) != 0;
}

static void script_set_number(VARIANT *out, double r, bool prefer_i2 = false, bool force_r8 = false)
{
    tt_VariantInit(out);
    if (!force_r8 && std::isfinite(r) && !(r == 0.0 && std::signbit(r))) {
        if (prefer_i2 && r >= -32768.0 && r <= 32767.0 && (double)(SHORT)r == r) {
            out->vt = VT_I2;
            out->iVal = (SHORT)r;
            return;
        }
        if (double_fits_i4(r)) {
            out->vt = VT_I4;
            out->lVal = (LONG)r;
            return;
        }
    }
    out->vt = VT_R8;
    out->dblVal = r;
}

static bool script_strict_eq(const VARIANT &a, const VARIANT &b)
{
    if (a.vt == VT_EMPTY && b.vt == VT_EMPTY) return true;
    if (a.vt == VT_NULL && b.vt == VT_NULL) return true;
    if (a.vt == VT_NULL && b.vt == VT_DISPATCH && !b.pdispVal) return true;
    if (b.vt == VT_NULL && a.vt == VT_DISPATCH && !a.pdispVal) return true;
    if (a.vt == VT_BOOL && b.vt == VT_BOOL) return (a.boolVal != 0) == (b.boolVal != 0);
    if (a.vt == VT_BSTR && b.vt == VT_BSTR) return script_to_string(a, false) == script_to_string(b, false);
    if (script_is_numeric_vt(a.vt) && script_is_numeric_vt(b.vt)) {
        double da = 0.0, db = 0.0;
        script_to_number(a, &da, false);
        script_to_number(b, &db, false);
        return !std::isnan(da) && !std::isnan(db) && da == db;
    }
    if (a.vt == VT_DISPATCH && b.vt == VT_DISPATCH) return a.pdispVal == b.pdispVal;
    return false;
}

static bool script_abstract_eq(const VARIANT &a, const VARIANT &b, bool vbs)
{
    if (!vbs) {
        if (a.vt == b.vt || (script_is_numeric_vt(a.vt) && script_is_numeric_vt(b.vt)))
            return script_strict_eq(a, b);
        bool a_null = (a.vt == VT_NULL || (a.vt == VT_DISPATCH && !a.pdispVal));
        bool b_null = (b.vt == VT_NULL || (b.vt == VT_DISPATCH && !b.pdispVal));
        if ((a.vt == VT_EMPTY && b_null) || (b.vt == VT_EMPTY && a_null) || (a_null && b_null)) return true;
        if (a.vt == VT_BOOL || b.vt == VT_BOOL ||
            (script_is_numeric_vt(a.vt) && b.vt == VT_BSTR) ||
            (a.vt == VT_BSTR && script_is_numeric_vt(b.vt))) {
            double da = 0.0, db = 0.0;
            script_to_number(a, &da, false);
            script_to_number(b, &db, false);
            return !std::isnan(da) && !std::isnan(db) && da == db;
        }
        if (a.vt == VT_DISPATCH && a.pdispVal) {
            VARIANT pa;
            if (script_to_primitive(a, &pa)) {
                bool eq = script_abstract_eq(pa, b, false);
                tt_VariantClear(&pa);
                return eq;
            }
        }
        if (b.vt == VT_DISPATCH && b.pdispVal) {
            VARIANT pb;
            if (script_to_primitive(b, &pb)) {
                bool eq = script_abstract_eq(a, pb, false);
                tt_VariantClear(&pb);
                return eq;
            }
        }
        return false;
    }
    /* VBScript equality (caller handles VT_NULL propagation) */
    if (a.vt == VT_EMPTY && b.vt == VT_EMPTY) return true;
    if (a.vt == VT_EMPTY) {
        if (b.vt == VT_BSTR) return script_to_string(b, true).empty();
        if (b.vt == VT_BOOL) return b.boolVal == VARIANT_FALSE;
        if (script_is_numeric_vt(b.vt)) { double db = 0.0; script_to_number(b, &db, true); return db == 0.0; }
        return false;
    }
    if (b.vt == VT_EMPTY) return script_abstract_eq(b, a, true);
    if (a.vt == VT_BSTR && b.vt == VT_BSTR) return script_to_string(a, true) == script_to_string(b, true);
    if (a.vt == VT_BSTR || b.vt == VT_BSTR) return false;
    if ((script_is_numeric_vt(a.vt) || a.vt == VT_BOOL) && (script_is_numeric_vt(b.vt) || b.vt == VT_BOOL)) {
        double da = 0.0, db = 0.0;
        script_to_number(a, &da, true);
        script_to_number(b, &db, true);
        return da == db;
    }
    if (a.vt == VT_DISPATCH && b.vt == VT_DISPATCH) return a.pdispVal == b.pdispVal;
    return false;
}

static bool script_compare_rel(const VARIANT &a, const VARIANT &b, bool vbs, int *cmp_out)
{
    if (!vbs) {
        VARIANT pa, pb;
        tt_VariantInit(&pa); tt_VariantInit(&pb);
        if (a.vt == VT_DISPATCH && a.pdispVal && script_to_primitive(a, &pa)) {} else tt_VariantCopy(&pa, &a);
        if (b.vt == VT_DISPATCH && b.pdispVal && script_to_primitive(b, &pb)) {} else tt_VariantCopy(&pb, &b);
        bool ok = true;
        if (pa.vt == VT_BSTR && pb.vt == VT_BSTR) {
            std::u16string sa = script_to_string(pa, false), sb = script_to_string(pb, false);
            *cmp_out = (sa < sb) ? -1 : (sa > sb) ? 1 : 0;
        } else {
            double da = 0.0, db = 0.0;
            script_to_number(pa, &da, false);
            script_to_number(pb, &db, false);
            if (std::isnan(da) || std::isnan(db)) ok = false;
            else *cmp_out = (da < db) ? -1 : (da > db) ? 1 : 0;
        }
        tt_VariantClear(&pa); tt_VariantClear(&pb);
        return ok;
    }
    if (a.vt == VT_EMPTY && b.vt == VT_EMPTY) { *cmp_out = 0; return true; }
    if (a.vt == VT_BSTR && b.vt == VT_BSTR) {
        std::u16string sa = script_to_string(a, true), sb = script_to_string(b, true);
        *cmp_out = (sa < sb) ? -1 : (sa > sb) ? 1 : 0;
        return true;
    }
    if (a.vt == VT_BSTR && b.vt == VT_EMPTY) {
        *cmp_out = script_to_string(a, true).empty() ? 0 : 1;
        return true;
    }
    if (a.vt == VT_EMPTY && b.vt == VT_BSTR) {
        *cmp_out = script_to_string(b, true).empty() ? 0 : -1;
        return true;
    }
    if (a.vt == VT_BSTR && (script_is_numeric_vt(b.vt) || b.vt == VT_BOOL)) { *cmp_out = 1; return true; }
    if (b.vt == VT_BSTR && (script_is_numeric_vt(a.vt) || a.vt == VT_BOOL)) { *cmp_out = -1; return true; }
    double da = 0.0, db = 0.0;
    script_to_number(a, &da, true);
    script_to_number(b, &db, true);
    if (std::isnan(da) || std::isnan(db)) return false;
    *cmp_out = (da < db) ? -1 : (da > db) ? 1 : 0;
    return true;
}

static std::u16string script_typeof(const VARIANT &v)
{
    switch (v.vt) {
    case VT_EMPTY: return u"undefined";
    case VT_NULL:  return u"object";
    case VT_BOOL:  return u"boolean";
    case VT_BSTR:  return u"string";
    case VT_DISPATCH: {
        if (!v.pdispVal) return u"object";
        void *raw = nullptr;
        if (SUCCEEDED(v.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
            auto *sd = static_cast<ScriptDispatchObj *>(raw);
            bool is_fn = sd->is_script_func();
            sd->Release();
            if (is_fn) return u"function";
        }
        return u"object";
    }
    default:
        return script_is_numeric_vt(v.vt) ? u"number" : u"unknown";
    }
}

/* OLE Automation DATE helpers (epoch 1899-12-30) */
static int64_t ole_ymd_to_days(int y, int m, int d)
{
    int64_t yr = y;
    int64_t mo = m;
    if (mo <= 2) { yr -= 1; mo += 12; }
    int64_t era = (yr >= 0 ? yr : yr - 399) / 400;
    int64_t yoe = yr - era * 400;
    int64_t doy = (153 * (mo - 3) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 693899; /* 1899-12-30 -> 0 */
}

static void ole_days_to_ymd(int64_t ole_days, int *y, int *m, int *d, int *dow)
{
    int64_t z = ole_days + 693899;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t yr = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int day = (int)(doy - (153 * mp + 2) / 5 + 1);
    int mon = (int)(mp + (mp < 10 ? 3 : -9));
    yr += (mon <= 2);
    *y = (int)yr;
    *m = mon;
    *d = day;
    if (dow) {
        /* 1899-12-30 was Saturday (7 in VBS Sun=1..Sat=7) */
        int64_t w = (ole_days + 6) % 7;
        if (w < 0) w += 7;
        *dow = (int)w + 1; /* 1=Sun..7=Sat */
    }
}

static bool ole_date_unpack(double dt, int *y, int *m, int *d, int *hh, int *mm, int *ss, int *dow = nullptr)
{
    if (!std::isfinite(dt) || dt <= -657435.0 || dt >= 2958466.0) {
        *y = 1899; *m = 12; *d = 30; *hh = 0; *mm = 0; *ss = 0;
        if (dow) *dow = 7;
        return false;
    }
    int64_t days = (int64_t)std::trunc(dt);
    double frac = fabs(dt - (double)days);
    int64_t tot_sec = (int64_t)llround(frac * 86400.0);
    if (tot_sec >= 86400) {
        tot_sec -= 86400;
        days += (dt >= 0.0) ? 1 : -1;
    }
    ole_days_to_ymd(days, y, m, d, dow);
    *hh = (int)(tot_sec / 3600);
    *mm = (int)((tot_sec % 3600) / 60);
    *ss = (int)(tot_sec % 60);
    return true;
}

static double ole_date_pack(int y, int m, int d, int hh, int mm, int ss)
{
    int64_t days = ole_ymd_to_days(y, m, d);
    double frac = (double)(hh * 3600 + mm * 60 + ss) / 86400.0;
    return (days >= 0) ? ((double)days + frac) : ((double)days - frac);
}

static double ole_date_to_linear_days(double dt)
{
    double id = std::trunc(dt);
    double frac = fabs(dt - id);
    return id + frac;
}

static bool script_parse_number(const std::u16string &t, VARIANT *out, bool is_vbs)
{
    std::string s = u16_to_utf8(t);
    if (s.empty()) return false;
    if (is_vbs && s.size() >= 2 && s[0] == '&') {
        if (s.size() >= 3 && (s[1] == 'h' || s[1] == 'H')) {
            std::string hex = s.substr(2);
            bool force_i4 = (!hex.empty() && hex.back() == '&');
            if (force_i4) hex.pop_back();
            char *end = nullptr;
            unsigned long long v = strtoull(hex.c_str(), &end, 16);
            if (end && *end == 0 && end != hex.c_str() && v <= 0xFFFFFFFFull) {
                if (!force_i4 && v <= 0xFFFFull) { out->vt = VT_I2; out->iVal = (SHORT)(uint16_t)v; }
                else { out->vt = VT_I4; out->lVal = (LONG)(uint32_t)v; }
                return true;
            }
            return false;
        }
        if ((s.size() >= 3 && (s[1] == 'o' || s[1] == 'O')) || (s[1] >= '0' && s[1] <= '7')) {
            std::string oct = (s[1] == 'o' || s[1] == 'O') ? s.substr(2) : s.substr(1);
            bool force_i4 = (!oct.empty() && oct.back() == '&');
            if (force_i4) oct.pop_back();
            char *end = nullptr;
            unsigned long long v = strtoull(oct.c_str(), &end, 8);
            if (end && *end == 0 && end != oct.c_str() && v <= 0xFFFFFFFFull) {
                if (!force_i4 && v <= 0xFFFFull) { out->vt = VT_I2; out->iVal = (SHORT)(uint16_t)v; }
                else { out->vt = VT_I4; out->lVal = (LONG)(uint32_t)v; }
                return true;
            }
            return false;
        }
        return false;
    }
    if (!is_vbs && s.size() >= 3 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        double acc = 0.0;
        for (size_t i = 2; i < s.size(); i++) {
            char c = s[i];
            int d = (c >= '0' && c <= '9') ? (c - '0') : (c >= 'a' && c <= 'f') ? (c - 'a' + 10) :
                    (c >= 'A' && c <= 'F') ? (c - 'A' + 10) : -1;
            if (d < 0) return false;
            acc = acc * 16.0 + d;
        }
        script_set_number(out, acc);
        return true;
    }
    if (!is_vbs && s.size() >= 2 && s[0] == '0' && s[1] >= '0' && s[1] <= '9' &&
        s.find_first_of(".eE") == std::string::npos) {
        bool all_oct = true, all_dec = true;
        for (char c : s) {
            if (c < '0' || c > '9') { all_oct = false; all_dec = false; break; }
            if (c > '7') all_oct = false;
        }
        if (all_dec) {
            double acc = 0.0;
            int base = all_oct ? 8 : 10;
            for (char c : s) acc = acc * (double)base + (double)(c - '0');
            script_set_number(out, acc);
            return true;
        }
        return false;
    }
    if (s[0] == '+' || s[0] == '-') return false; /* handled by unary +/- */
    char *end = nullptr;
    if (s.find_first_of(".eE") != std::string::npos) {
        double d = strtod(s.c_str(), &end);
        if (end && *end == 0 && end != s.c_str()) {
            out->vt = VT_R8;
            out->dblVal = d;
            return true;
        }
        return false;
    }
    long long v = strtoll(s.c_str(), &end, 10);
    if (end && *end == 0 && end != s.c_str()) {
        if (is_vbs && v >= -32768 && v <= 32767) { out->vt = VT_I2; out->iVal = (SHORT)v; }
        else if (v >= INT32_MIN && v <= INT32_MAX) { out->vt = VT_I4; out->lVal = (LONG)v; }
        else { out->vt = VT_R8; out->dblVal = (double)v; }
        return true;
    }
    return false;
}

static bool script_parse_func_expr(const std::u16string &t, const std::shared_ptr<ScriptRuntimeState> &st,
                                   ScriptDispatchObj *closure, VARIANT *out)
{
    if (t.size() < 11 || t.compare(0, 8, u"function") != 0) return false;
    if (script_is_ident_char(t[8])) return false;
    size_t lp = t.find('(', 8);
    if (lp == std::u16string::npos) return false;
    size_t rp = t.find(')', lp + 1);
    if (rp == std::u16string::npos) return false;
    size_t lb = t.find('{', rp + 1);
    if (lb == std::u16string::npos || t.back() != '}') return false;
    int brc = 0; char16_t q = 0;
    for (size_t i = lb; i < t.size(); i++) {
        char16_t c = t[i];
        if (q) { if (c == '\\' && i + 1 < t.size()) { i++; continue; } if (c == q) q = 0; continue; }
        if (c == '"' || c == '\'') { q = c; continue; }
        if (c == '{') brc++;
        else if (c == '}') { brc--; if (brc == 0 && i + 1 < t.size()) return false; }
    }
    if (brc != 0) return false;
    std::vector<std::u16string> raw_params, params;
    script_split_top(t.substr(lp + 1, rp - lp - 1), ',', raw_params);
    for (auto &p : raw_params) {
        auto tp = script_trim(p);
        if (!tp.empty()) params.push_back(std::move(tp));
    }
    auto *fn = new (std::nothrow) ScriptDispatchObj(st, u"Function");
    if (!fn) return false;
    if (st) {
        ComBox<ScriptDispatchObj> fp;
        pthread_mutex_lock(&st->mu);
        fp = st->fn_proto;
        pthread_mutex_unlock(&st->mu);
        if (fp) fn->set_proto(fp->ptr);
    }
    fn->set_proc(script_trim(t.substr(lb + 1, t.size() - lb - 2)), std::move(params), false, u"", false, closure);
    auto *proto = new (std::nothrow) ScriptDispatchObj(st, u"Object");
    if (!proto) { fn->Release(); return false; }
    if (st) {
        ComBox<ScriptDispatchObj> op;
        pthread_mutex_lock(&st->mu);
        op = st->obj_proto;
        pthread_mutex_unlock(&st->mu);
        if (op) proto->set_proto(op->ptr);
    }
    VARIANT pv; tt_VariantInit(&pv); pv.vt = VT_DISPATCH; pv.pdispVal = static_cast<IDispatch *>(proto);
    fn->set_member(u"prototype", pv, false, false, false, {}, false);
    VARIANT fv; tt_VariantInit(&fv); fv.vt = VT_DISPATCH; fv.pdispVal = static_cast<IDispatch *>(fn);
    proto->set_member(u"constructor", fv, false, false, false, {}, false);
    proto->Release();
    out->vt = VT_DISPATCH;
    out->pdispVal = static_cast<IDispatch *>(fn);
    return true;
}

constexpr size_t SCRIPT_ARR_LOOP_CAP = 65536;

static size_t script_clamp_arr_len(double d)
{
    if (!std::isfinite(d) || d <= 0.0) return 0;
    if (d >= 2147483647.0) return 0x7FFFFFFFu;
    return (size_t)d;
}

static size_t script_arr_len(ScriptDispatchObj *arr)
{
    VARIANT lv; tt_VariantInit(&lv);
    size_t len = 0;
    if (arr && arr->get_member(u"length", &lv)) {
        double d = 0.0;
        if (script_to_number(lv, &d, false)) len = script_clamp_arr_len(d);
    }
    tt_VariantClear(&lv);
    return len;
}

static void script_arr_set_len(ScriptDispatchObj *arr, size_t len)
{
    if (!arr) return;
    if (len > 0x7FFFFFFFu) len = 0x7FFFFFFFu;
    VARIANT lv; tt_VariantInit(&lv);
    lv.vt = VT_I4; lv.lVal = (LONG)len;
    arr->set_member(u"length", lv, false, false, false, {}, false);
}

static double script_time_clip(double ms)
{
    if (!std::isfinite(ms) || fabs(ms) > 8.64e15) return NAN;
    return trunc(ms) + 0.0;
}

static double script_now_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)(ts.tv_nsec / 1000000);
}

static double script_utc_from_parts(double y, double m, double d, double H, double M, double S, double MS)
{
    if (!std::isfinite(y) || !std::isfinite(m) || !std::isfinite(d) ||
        !std::isfinite(H) || !std::isfinite(M) || !std::isfinite(S) || !std::isfinite(MS))
        return NAN;
    if (fabs(y) > 1e8 || fabs(m) > 1e8 || fabs(d) > 1e9) return NAN;
    int64_t yi = (int64_t)trunc(y);
    int64_t mi = (int64_t)trunc(m);
    int64_t di = (int64_t)trunc(d);
    if (mi >= 0) { yi += mi / 12; mi %= 12; }
    else { int64_t q = (-mi + 11) / 12; yi -= q; mi += q * 12; }
    int64_t yy = yi - (mi <= 1 ? 1 : 0);
    int64_t era = (yy >= 0 ? yy : yy - 399) / 400;
    int64_t yoe = yy - era * 400;
    int64_t doy = (153 * (mi + (mi > 1 ? -2 : 10)) + 2) / 5 + (di - 1);
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + doe - 719468;
    double ms = (double)days * 86400000.0 + trunc(H) * 3600000.0 + trunc(M) * 60000.0 + trunc(S) * 1000.0 + trunc(MS);
    return script_time_clip(ms);
}

static double script_local_offset_ms(double utc_ms)
{
    if (!std::isfinite(utc_ms)) return 0.0;
    double sec_d = floor(utc_ms / 1000.0);
    if (sec_d < 0.0 || sec_d > 2147483647.0) sec_d = 1704067200.0; /* clamp within 32-bit time_t */
    time_t tt = (time_t)(int64_t)sec_d;
    struct tm lt{}, gt{};
    if (!localtime_r(&tt, &lt) || !gmtime_r(&tt, &gt)) return 0.0;
    double l_utc = script_utc_from_parts(lt.tm_year + 1900, lt.tm_mon, lt.tm_mday, lt.tm_hour, lt.tm_min, lt.tm_sec, 0);
    double g_utc = script_utc_from_parts(gt.tm_year + 1900, gt.tm_mon, gt.tm_mday, gt.tm_hour, gt.tm_min, gt.tm_sec, 0);
    return std::isfinite(l_utc) && std::isfinite(g_utc) ? (l_utc - g_utc) : 0.0;
}

static bool script_date_parts(double ms, bool utc, int *y, int *mon, int *mday, int *wday, int *H, int *M, int *S, int *MS)
{
    if (!std::isfinite(ms)) return false;
    double t = utc ? ms : (ms + script_local_offset_ms(ms));
    if (!std::isfinite(t)) return false;
    double fms = floor(t);
    int64_t days = (int64_t)floor(fms / 86400000.0);
    int64_t rem = (int64_t)(fms - (double)days * 86400000.0);
    if (rem < 0) { rem += 86400000; days--; }
    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t yi = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t dd = doy - (153 * mp + 2) / 5 + 1;
    int64_t mm = mp + (mp < 10 ? 3 : -9);
    yi += (mm <= 2 ? 1 : 0);
    int64_t wd = (days + 4) % 7;
    if (wd < 0) wd += 7;
    *y = (int)yi; *mon = (int)(mm - 1); *mday = (int)dd; *wday = (int)wd;
    *H = (int)(rem / 3600000); rem %= 3600000;
    *M = (int)(rem / 60000); rem %= 60000;
    *S = (int)(rem / 1000);
    *MS = (int)(rem % 1000);
    return true;
}

static double script_local_to_utc(double local_ms)
{
    if (!std::isfinite(local_ms)) return NAN;
    return script_time_clip(local_ms - script_local_offset_ms(local_ms));
}

static const char16_t *script_hresult_err_name(HRESULT hr)
{
    DWORD code = (DWORD)hr;
    switch (code) {
    case 0x800A13A5u: /* E_INVALID_LENGTH */
    case 0x800A13A3u: /* E_PRECISION_OUT_OF_RANGE */
    case 0x800A13A2u: /* E_FRACTION_DIGITS_OUT_OF_RANGE */
    case 0x800A0009u: /* E_SUBSCRIPT_OUT_OF_RANGE */
        return u"RangeError";
    case 0x800A13A0u: /* E_URI_INVALID_CHAR */
    case 0x800A13A1u: /* E_URI_INVALID_CODING */
        return u"URIError";
    case 0x800A1399u: /* E_REGEXP_SYNTAX_ERROR */
        return u"RegExpError";
    case 0x800A1390u: /* E_ILLEGAL_ASSIGN */
        return u"ReferenceError";
    case 0x800A1389u: case 0x800A138Au: case 0x800A138Du: case 0x800A138Eu:
    case 0x800A138Fu: case 0x800A1391u: case 0x800A1392u: case 0x800A1394u:
    case 0x800A1396u: case 0x800A1397u: case 0x800A1398u: case 0x800A13A7u:
    case 0x800A01B6u: case 0x800A01C1u: case 0x800A01A8u: case 0x800A01BDu:
    case 0x800A0005u:
        return u"TypeError";
    default:
        if (code >= 0x800A03EAu && code <= 0x800A0415u) return u"SyntaxError";
        return u"Error";
    }
}

static ScriptDispatchObj *script_make_js_obj(const std::shared_ptr<ScriptRuntimeState> &st, const std::u16string &kind)
{
    auto *obj = new (std::nothrow) ScriptDispatchObj(st, kind);
    if (!obj || !st) return obj;
    ComBox<ScriptDispatchObj> pr;
    pthread_mutex_lock(&st->mu);
    if (kind == u"Array") pr = st->arr_proto;
    else if (kind == u"Function") pr = st->fn_proto;
    else if (kind == u"String") pr = st->str_proto;
    else if (kind == u"Number") pr = st->num_proto;
    else if (kind == u"Boolean") pr = st->bool_proto;
    else if (kind == u"Error") pr = st->err_proto;
    else if (kind == u"Date") pr = st->date_proto;
    else if (kind == u"RegExp") pr = st->regexp_proto;
    else if (kind == u"Enumerator") pr = st->enum_proto;
    else pr = st->obj_proto;
    pthread_mutex_unlock(&st->mu);
    if (pr) obj->set_proto(pr->ptr);
    return obj;
}

static std::u16string script_uri_encode(const std::u16string &in, bool is_comp)
{
    std::string utf8 = u16_to_utf8(in);
    std::string out;
    out.reserve(utf8.size() * 2);
    static const char *hex = "0123456789ABCDEF";
    for (unsigned char c : utf8) {
        bool safe = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                    c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')';
        if (!is_comp && (c == ';' || c == ',' || c == '/' || c == '?' || c == ':' || c == '@' ||
                         c == '&' || c == '=' || c == '+' || c == '$' || c == '#'))
            safe = true;
        if (safe) out.push_back((char)c);
        else { out.push_back('%'); out.push_back(hex[c >> 4]); out.push_back(hex[c & 15]); }
    }
    return utf8_to_u16(out);
}

static std::u16string script_uri_decode(const std::u16string &in)
{
    std::string utf8 = u16_to_utf8(in);
    std::string out;
    out.reserve(utf8.size());
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < utf8.size(); i++) {
        if (utf8[i] == '%' && i + 2 < utf8.size()) {
            int h1 = hv(utf8[i + 1]), h2 = hv(utf8[i + 2]);
            if (h1 >= 0 && h2 >= 0) {
                out.push_back((char)((h1 << 4) | h2));
                i += 2;
                continue;
            }
        }
        out.push_back(utf8[i]);
    }
    return utf8_to_u16(out);
}

static HRESULT script_invoke_builtin(ScriptDispatchObj *fn, int bid, const VARIANT *this_val,
                                     const std::vector<VARIANT> &args, VARIANT *out, IServiceProvider_ *sp)
{
    auto st = fn ? fn->state() : std::shared_ptr<ScriptRuntimeState>();
    auto arg_num = [&](size_t idx, double def = NAN) -> double {
        if (idx >= args.size()) return def;
        double d = def;
        script_to_number(args[idx], &d, false);
        return d;
    };
    auto arg_str = [&](size_t idx, const std::u16string &def = u"") -> std::u16string {
        return idx < args.size() ? script_to_string(args[idx], false) : def;
    };
    auto get_this_sd = [&]() -> ScriptDispatchObj * {
        if (!this_val || this_val->vt != VT_DISPATCH || !this_val->pdispVal) return nullptr;
        void *raw = nullptr;
        if (SUCCEEDED(this_val->pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw)
            return static_cast<ScriptDispatchObj *>(raw);
        return nullptr;
    };

    switch (bid) {
    case JSB_EVAL: {
        if (args.empty()) return S_OK;
        if (args[0].vt != VT_BSTR) {
            if (out) return tt_VariantCopy(out, &args[0]);
            return S_OK;
        }
        std::u16string code;
        if (!safe_read_wstr(args[0].bstrVal, &code, true)) return E_INVALIDARG;
        ComBox<ScriptDispatchObj> tgt = fn->get_eval_scope();
        if (!tgt && st) {
            pthread_mutex_lock(&st->mu);
            tgt = st->global_scope.lock();
            pthread_mutex_unlock(&st->mu);
        }
        if (!tgt) return S_OK;
        ScriptCallerGuard caller_guard(true, sp);
        return script_eval_block(tgt->ptr, st, code, false, out, 0);
    }
    case JSB_ISNAN:
        if (out) { out->vt = VT_BOOL; out->boolVal = std::isnan(arg_num(0, NAN)) ? VARIANT_TRUE : VARIANT_FALSE; }
        return S_OK;
    case JSB_ISFINITE:
        if (out) { out->vt = VT_BOOL; out->boolVal = std::isfinite(arg_num(0, NAN)) ? VARIANT_TRUE : VARIANT_FALSE; }
        return S_OK;
    case JSB_PARSEINT: {
        if (!out) return S_OK;
        std::string s = u16_to_utf8(script_trim(arg_str(0)));
        int radix = args.size() >= 2 ? script_to_int32(arg_num(1, 0.0)) : 0;
        if (radix != 0 && (radix < 2 || radix > 36)) { script_set_number(out, NAN); return S_OK; }
        size_t p = 0; bool neg = false;
        if (p < s.size() && (s[p] == '+' || s[p] == '-')) { neg = (s[p] == '-'); p++; }
        if ((radix == 0 || radix == 16) && p + 1 < s.size() && s[p] == '0' && (s[p + 1] == 'x' || s[p + 1] == 'X')) {
            radix = 16; p += 2;
        } else if (radix == 0) {
            radix = (p < s.size() && s[p] == '0' && p + 1 < s.size() && s[p + 1] >= '0' && s[p + 1] <= '7') ? 8 : 10;
        }
        double acc = 0.0; bool any = false;
        while (p < s.size()) {
            char c = s[p++];
            int d = (c >= '0' && c <= '9') ? (c - '0') : (c >= 'a' && c <= 'z') ? (c - 'a' + 10) :
                    (c >= 'A' && c <= 'Z') ? (c - 'A' + 10) : -1;
            if (d < 0 || d >= radix) break;
            acc = acc * radix + d;
            any = true;
        }
        script_set_number(out, any ? (neg ? -acc : acc) : NAN);
        return S_OK;
    }
    case JSB_PARSEFLOAT: {
        if (!out) return S_OK;
        std::string s = u16_to_utf8(script_trim(arg_str(0)));
        if (s.rfind("Infinity", 0) == 0 || s.rfind("+Infinity", 0) == 0) { script_set_number(out, INFINITY); return S_OK; }
        if (s.rfind("-Infinity", 0) == 0) { script_set_number(out, -INFINITY); return S_OK; }
        char *end = nullptr;
        double d = strtod(s.c_str(), &end);
        script_set_number(out, (end && end != s.c_str()) ? d : NAN);
        return S_OK;
    }
    case JSB_ENCODEURI:
    case JSB_ENCODEURICOMP:
        if (out) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(script_uri_encode(arg_str(0, u"undefined"), bid == JSB_ENCODEURICOMP)); }
        return S_OK;
    case JSB_DECODEURI:
    case JSB_DECODEURICOMP:
        if (out) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(script_uri_decode(arg_str(0, u"undefined"))); }
        return S_OK;
    case JSB_ESCAPE: {
        if (!out) return S_OK;
        std::u16string s = arg_str(0, u"undefined"), r;
        static const char *hx = "0123456789ABCDEF";
        for (char16_t c : s) {
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                c == '@' || c == '*' || c == '_' || c == '+' || c == '-' || c == '.' || c == '/') {
                r.push_back(c);
            } else if (c < 0x100) {
                r.push_back('%'); r.push_back((char16_t)hx[(c >> 4) & 15]); r.push_back((char16_t)hx[c & 15]);
            } else {
                r.append(u"%u");
                r.push_back((char16_t)hx[(c >> 12) & 15]); r.push_back((char16_t)hx[(c >> 8) & 15]);
                r.push_back((char16_t)hx[(c >> 4) & 15]); r.push_back((char16_t)hx[c & 15]);
            }
        }
        out->vt = VT_BSTR; out->bstrVal = alloc_bstr(r);
        return S_OK;
    }
    case JSB_UNESCAPE: {
        if (!out) return S_OK;
        std::u16string s = arg_str(0, u"undefined"), r;
        auto hv = [](char16_t c) -> int {
            if (c >= '0' && c <= '9') return (int)(c - '0');
            if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
            if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
            return -1;
        };
        for (size_t i = 0; i < s.size(); i++) {
            if (s[i] == '%' && i + 5 < s.size() && (s[i + 1] == 'u' || s[i + 1] == 'U')) {
                int a = hv(s[i + 2]), b = hv(s[i + 3]), c = hv(s[i + 4]), d = hv(s[i + 5]);
                if (a >= 0 && b >= 0 && c >= 0 && d >= 0) { r.push_back((char16_t)((a << 12) | (b << 8) | (c << 4) | d)); i += 5; continue; }
            }
            if (s[i] == '%' && i + 2 < s.size()) {
                int a = hv(s[i + 1]), b = hv(s[i + 2]);
                if (a >= 0 && b >= 0) { r.push_back((char16_t)((a << 4) | b)); i += 2; continue; }
            }
            r.push_back(s[i]);
        }
        out->vt = VT_BSTR; out->bstrVal = alloc_bstr(r);
        return S_OK;
    }
    case JSB_SCRIPTENGINE:
        if (out) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr((st && st->is_vbscript) ? u"VBScript" : u"JScript"); }
        return S_OK;
    case JSB_SCRIPTENGINE_MAJOR:
        if (out) { out->vt = VT_I4; out->lVal = 5; }
        return S_OK;
    case JSB_SCRIPTENGINE_MINOR:
        if (out) { out->vt = VT_I4; out->lVal = 8; }
        return S_OK;
    case JSB_SCRIPTENGINE_BUILD:
        if (out) { out->vt = VT_I4; out->lVal = 16384; }
        return S_OK;
    case JSB_MATH_MAX: {
        if (!out) return S_OK;
        if (args.empty()) { script_set_number(out, -INFINITY); return S_OK; }
        double best = -INFINITY;
        for (size_t i = 0; i < args.size(); i++) {
            double d = arg_num(i);
            if (std::isnan(d)) { best = NAN; break; }
            if (d > best || (d == 0.0 && best == 0.0 && !std::signbit(d))) best = d;
        }
        script_set_number(out, best);
        return S_OK;
    }
    case JSB_MATH_MIN: {
        if (!out) return S_OK;
        if (args.empty()) { script_set_number(out, INFINITY); return S_OK; }
        double best = INFINITY;
        for (size_t i = 0; i < args.size(); i++) {
            double d = arg_num(i);
            if (std::isnan(d)) { best = NAN; break; }
            if (d < best || (d == 0.0 && best == 0.0 && std::signbit(d))) best = d;
        }
        script_set_number(out, best);
        return S_OK;
    }
    case JSB_MATH_ABS:    if (out) script_set_number(out, fabs(arg_num(0))); return S_OK;
    case JSB_MATH_FLOOR:  if (out) script_set_number(out, floor(arg_num(0))); return S_OK;
    case JSB_MATH_CEIL:   if (out) script_set_number(out, ceil(arg_num(0))); return S_OK;
    case JSB_MATH_ROUND:  if (out) { double x = arg_num(0); script_set_number(out, std::isnan(x) ? NAN : floor(x + 0.5)); } return S_OK;
    case JSB_MATH_POW:    if (out) script_set_number(out, pow(arg_num(0), arg_num(1))); return S_OK;
    case JSB_MATH_SQRT:   if (out) script_set_number(out, sqrt(arg_num(0))); return S_OK;
    case JSB_MATH_SIN:    if (out) script_set_number(out, sin(arg_num(0))); return S_OK;
    case JSB_MATH_COS:    if (out) script_set_number(out, cos(arg_num(0))); return S_OK;
    case JSB_MATH_TAN:    if (out) script_set_number(out, tan(arg_num(0))); return S_OK;
    case JSB_MATH_ASIN:   if (out) script_set_number(out, asin(arg_num(0))); return S_OK;
    case JSB_MATH_ACOS:   if (out) script_set_number(out, acos(arg_num(0))); return S_OK;
    case JSB_MATH_ATAN:   if (out) script_set_number(out, atan(arg_num(0))); return S_OK;
    case JSB_MATH_ATAN2:  if (out) script_set_number(out, atan2(arg_num(0), arg_num(1))); return S_OK;
    case JSB_MATH_EXP:    if (out) script_set_number(out, exp(arg_num(0))); return S_OK;
    case JSB_MATH_LOG:    if (out) script_set_number(out, log(arg_num(0))); return S_OK;
    case JSB_MATH_RANDOM: if (out) script_set_number(out, (double)(rand() % 1000000) / 1000000.0, false, true); return S_OK;

    case JSB_OBJ_CTOR: {
        if (!out) return S_OK;
        if (!args.empty() && args[0].vt == VT_DISPATCH && args[0].pdispVal) { tt_VariantCopy(out, &args[0]); return S_OK; }
        std::u16string okind = u"Object";
        if (!args.empty()) {
            if (script_is_numeric_vt(args[0].vt)) okind = u"Number";
            else if (args[0].vt == VT_BSTR) okind = u"String";
            else if (args[0].vt == VT_BOOL) okind = u"Boolean";
        }
        auto *o = script_make_js_obj(st, okind);
        if (!o) return E_OUTOFMEMORY;
        if (!args.empty() && args[0].vt != VT_EMPTY && args[0].vt != VT_NULL) o->set_prim(args[0]);
        out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(o);
        return S_OK;
    }
    case JSB_ARR_CTOR: {
        if (!out) return S_OK;
        auto *a = script_make_js_obj(st, u"Array");
        if (!a) return E_OUTOFMEMORY;
        if (args.size() == 1 && script_is_numeric_vt(args[0].vt)) {
            double len = arg_num(0, 0.0);
            if (!std::isfinite(len) || len < 0.0 || len != floor(len) || len > 4294967295.0) {
                a->Release();
                return (HRESULT)0x800A13A5u; /* RangeError: Array length must be a finite positive integer */
            }
            script_arr_set_len(a, script_clamp_arr_len(len));
        } else {
            for (size_t i = 0; i < args.size(); i++) {
                char ib[32]; snprintf(ib, sizeof ib, "%zu", i);
                a->set_member(ascii_to_u16(ib), args[i], false);
            }
            script_arr_set_len(a, args.size());
        }
        out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(a);
        return S_OK;
    }
    case JSB_STR_CTOR:
        if (out) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(args.empty() ? u"" : script_to_string(args[0], false)); }
        return S_OK;
    case JSB_NUM_CTOR:
        if (out) script_set_number(out, args.empty() ? 0.0 : arg_num(0, NAN));
        return S_OK;
    case JSB_BOOL_CTOR:
        if (out) { out->vt = VT_BOOL; out->boolVal = (!args.empty() && script_to_bool(args[0], false)) ? VARIANT_TRUE : VARIANT_FALSE; }
        return S_OK;
    case JSB_ERR_CTOR: {
        if (!out) return S_OK;
        auto *e = script_make_js_obj(st, u"Error");
        if (!e) return E_OUTOFMEMORY;
        std::u16string msg = args.empty() ? u"" : arg_str(0);
        LONG num = 0;
        if (args.size() >= 2) {
            num = script_to_int32(arg_num(0, 0.0));
            msg = arg_str(1);
        } else if (args.size() == 1 && script_is_numeric_vt(args[0].vt)) {
            num = script_to_int32(arg_num(0, 0.0));
            msg.clear();
        }
        std::u16string enm = fn ? fn->proc_name_copy() : u"Error";
        if (enm.empty()) enm = u"Error";
        VARIANT mv; tt_VariantInit(&mv); mv.vt = VT_BSTR; mv.bstrVal = alloc_bstr(msg);
        e->set_member(u"message", mv, false, false, false, {}, true);
        e->set_member(u"description", mv, false, false, false, {}, true);
        tt_VariantClear(&mv);
        VARIANT nv; tt_VariantInit(&nv); nv.vt = VT_BSTR; nv.bstrVal = alloc_bstr(enm);
        e->set_member(u"name", nv, false, false, false, {}, false);
        tt_VariantClear(&nv);
        VARIANT numv; tt_VariantInit(&numv); numv.vt = VT_I4; numv.lVal = num;
        e->set_member(u"number", numv, false, false, false, {}, false);
        out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(e);
        return S_OK;
    }
    case JSB_DATE_CTOR:
        if (out) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(u"Thu Dec 10 2026 00:00:00 UTC"); }
        return S_OK;
    case JSB_FN_CTOR: {
        if (!out) return S_OK;
        std::vector<std::u16string> params;
        std::u16string body;
        if (!args.empty()) {
            body = arg_str(args.size() - 1);
            for (size_t i = 0; i + 1 < args.size(); i++) {
                std::vector<std::u16string> ps;
                script_split_top(arg_str(i), ',', ps);
                for (auto &p : ps) { auto tp = script_trim(p); if (!tp.empty()) params.push_back(std::move(tp)); }
            }
        }
        auto *f = script_make_js_obj(st, u"Function");
        if (!f) return E_OUTOFMEMORY;
        f->set_proc(body, std::move(params), false);
        out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(f);
        return S_OK;
    }

    case JSB_OBJ_TOLOCALESTR: {
        if (!out) return S_OK;
        if (auto *sd = get_this_sd()) {
            VARIANT ts; tt_VariantInit(&ts);
            bool got = sd->get_member(u"toString", &ts);
            sd->Release();
            if (got && ts.vt == VT_DISPATCH && ts.pdispVal) {
                void *raw = nullptr;
                if (SUCCEEDED(ts.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                    auto *fn_ts = static_cast<ScriptDispatchObj *>(raw);
                    if (fn_ts->builtin_id() != JSB_OBJ_TOLOCALESTR) {
                        HRESULT ihr = fn_ts->call_with_this(this_val, {}, out, nullptr);
                        fn_ts->Release();
                        tt_VariantClear(&ts);
                        return ihr;
                    }
                    fn_ts->Release();
                }
            }
            tt_VariantClear(&ts);
        }
        [[fallthrough]];
    }
    case JSB_OBJ_TOSTRING: {
        if (!out) return S_OK;
        std::u16string tag = u"Object";
        if (!this_val || this_val->vt == VT_EMPTY || this_val->vt == VT_NULL) tag = u"Object";
        else if (this_val->vt == VT_BOOL) tag = u"Boolean";
        else if (this_val->vt == VT_BSTR) tag = u"String";
        else if (script_is_numeric_vt(this_val->vt)) tag = u"Number";
        else if (auto *sd = get_this_sd()) {
            tag = sd->kind();
            if (tag == u"CallFrame" || tag == u"Global" || tag == u"Arguments" || tag == u"Enumerator") tag = u"Object";
            sd->Release();
        }
        out->vt = VT_BSTR;
        out->bstrVal = alloc_bstr(u"[object " + tag + u"]");
        return S_OK;
    }
    case JSB_OBJ_VALUEOF:
        if (out && this_val) {
            if (auto *sd = get_this_sd()) {
                bool hp = sd->get_prim(out);
                sd->Release();
                if (hp) return S_OK;
            }
            tt_VariantCopy(out, this_val);
        }
        return S_OK;
    case JSB_OBJ_HASOWNPROP: {
        if (!this_val || this_val->vt == VT_EMPTY || this_val->vt == VT_NULL) return (HRESULT)0x800A1396u;
        if (!out) return S_OK;
        bool has = false;
        std::u16string k = arg_str(0);
        if (auto *sd = get_this_sd()) {
            has = sd->has_own_member(k);
            sd->Release();
        } else if (this_val->vt == VT_DISPATCH && this_val->pdispVal && probe_com_vtable(this_val->pdispVal, 7)) {
            IDispatchEx_ *dex = nullptr;
            if (SUCCEEDED(this_val->pdispVal->QueryInterface(IID_IDispatchEx_, (void **)&dex)) && dex) {
                if (probe_com_vtable(dex, 9)) {
                    BSTR bn = alloc_bstr(k);
                    DISPID did = -1;
                    if (bn && SUCCEEDED(dex->GetDispID(bn, 0, &did))) has = true;
                    if (bn) tt_SysFreeString(bn);
                }
                dex->Release();
            } else {
                WCHAR *nm = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(k.c_str()));
                DISPID did = -1;
                if (SUCCEEDED(this_val->pdispVal->GetIDsOfNames(IID_NULL_, &nm, 1, 0, &did))) has = true;
            }
        }
        out->vt = VT_BOOL; out->boolVal = has ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    case JSB_OBJ_ISPROTOOF: {
        if (!this_val || this_val->vt == VT_EMPTY || this_val->vt == VT_NULL) return (HRESULT)0x800A1396u;
        if (!out) return S_OK;
        bool ok = false;
        auto *sd = get_this_sd();
        if (sd && !args.empty() && args[0].vt == VT_DISPATCH && args[0].pdispVal) {
            void *raw = nullptr;
            if (SUCCEEDED(args[0].pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                auto *other = static_cast<ScriptDispatchObj *>(raw);
                ok = sd->is_proto_of(other);
                other->Release();
            }
        }
        if (sd) sd->Release();
        out->vt = VT_BOOL; out->boolVal = ok ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    case JSB_OBJ_PROPISENUM: {
        if (!this_val || this_val->vt == VT_EMPTY || this_val->vt == VT_NULL) return (HRESULT)0x800A1396u;
        if (!out) return S_OK;
        bool ok = false;
        std::u16string k = arg_str(0);
        if (auto *sd = get_this_sd()) { ok = sd->has_own_enumerable(k); sd->Release(); }
        out->vt = VT_BOOL; out->boolVal = ok ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
    case JSB_FN_CALL:
    case JSB_FN_APPLY: {
        auto *target = get_this_sd();
        if (target && target->kind() != u"Function") { target->Release(); return (HRESULT)0x800A138Au; }
        IDispatch *ext_target = (!target && this_val && this_val->vt == VT_DISPATCH &&
                                 this_val->pdispVal && probe_com_vtable(this_val->pdispVal, 7))
                                    ? this_val->pdispVal : nullptr;
        if (!target && !ext_target) return (HRESULT)0x800A138Au;
        const VARIANT *t_arg = !args.empty() ? &args[0] : nullptr;
        std::vector<VARIANT> call_args;
        if (bid == JSB_FN_CALL) {
            for (size_t i = 1; i < args.size(); i++) {
                VARIANT c; tt_VariantInit(&c); tt_VariantCopy(&c, &args[i]); call_args.push_back(c);
            }
        } else if (args.size() >= 2 && args[1].vt == VT_DISPATCH && args[1].pdispVal) {
            void *raw = nullptr;
            if (SUCCEEDED(args[1].pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                auto *a = static_cast<ScriptDispatchObj *>(raw);
                size_t al = script_arr_len(a);
                for (size_t i = 0; i < al && i < 256; i++) {
                    char ib[32]; snprintf(ib, sizeof ib, "%zu", i);
                    VARIANT ev; tt_VariantInit(&ev);
                    a->get_member(ascii_to_u16(ib), &ev);
                    call_args.push_back(ev);
                }
                a->Release();
            }
        }
        HRESULT hr = target
            ? target->call_with_this(t_arg, call_args, out, sp)
            : script_call_external_disp(st, ext_target, t_arg, call_args, DISPATCH_METHOD_, out, sp);
        for (auto &v : call_args) tt_VariantClear(&v);
        if (target) target->Release();
        return hr;
    }
    case JSB_FN_TOSTRING: {
        auto *target = get_this_sd();
        if (!target || target->kind() != u"Function") {
            if (target) target->Release();
            return (HRESULT)0x800A138Au;
        }
        if (out) {
            std::u16string nm = target->proc_name_copy();
            std::u16string r;
            if (target->is_builtin_native()) {
                r = u"\nfunction " + nm + u"() {\n    [native code]\n}\n";
            } else {
                std::vector<std::u16string> ps = target->proc_params_copy();
                r = u"function " + (nm.empty() ? u"anonymous" : nm) + u"(";
                for (size_t i = 0; i < ps.size(); i++) { if (i > 0) r += u", "; r += ps[i]; }
                r += u") {\n" + target->proc_body_copy() + u"\n}";
            }
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(r);
        }
        target->Release();
        return S_OK;
    }

    case JSB_ARR_PUSH: {
        auto *a = get_this_sd();
        if (!a) return S_OK;
        size_t len = script_arr_len(a);
        for (const auto &v : args) {
            char ib[32]; snprintf(ib, sizeof ib, "%zu", len++);
            a->set_member(ascii_to_u16(ib), v, false);
        }
        script_arr_set_len(a, len);
        a->Release();
        if (out) script_set_number(out, (double)len);
        return S_OK;
    }
    case JSB_ARR_POP: {
        auto *a = get_this_sd();
        if (!a) return S_OK;
        size_t len = script_arr_len(a);
        if (len > 0) {
            len--;
            char ib[32]; snprintf(ib, sizeof ib, "%zu", len);
            std::u16string k = ascii_to_u16(ib);
            if (out) a->get_member(k, out);
            a->delete_member(k);
            script_arr_set_len(a, len);
        }
        a->Release();
        return S_OK;
    }
    case JSB_ARR_SHIFT: {
        auto *a = get_this_sd();
        if (!a) return S_OK;
        size_t len = script_arr_len(a);
        if (len > 0) {
            if (out) a->get_member(u"0", out);
            size_t lim = std::min(len, SCRIPT_ARR_LOOP_CAP);
            for (size_t i = 1; i < lim; i++) {
                char ib1[32], ib0[32];
                snprintf(ib1, sizeof ib1, "%zu", i);
                snprintf(ib0, sizeof ib0, "%zu", i - 1);
                VARIANT v; tt_VariantInit(&v);
                if (a->get_member(ascii_to_u16(ib1), &v)) a->set_member(ascii_to_u16(ib0), v, false);
                else a->delete_member(ascii_to_u16(ib0));
                tt_VariantClear(&v);
            }
            char ibl[32]; snprintf(ibl, sizeof ibl, "%zu", lim - 1);
            a->delete_member(ascii_to_u16(ibl));
            script_arr_set_len(a, len - 1);
        }
        a->Release();
        return S_OK;
    }
    case JSB_ARR_UNSHIFT: {
        auto *a = get_this_sd();
        if (!a) return S_OK;
        size_t len = script_arr_len(a), add = args.size();
        size_t lim = std::min(len, SCRIPT_ARR_LOOP_CAP);
        for (size_t i = lim; i > 0; i--) {
            char s1[32], s2[32];
            snprintf(s1, sizeof s1, "%zu", i - 1);
            snprintf(s2, sizeof s2, "%zu", i - 1 + add);
            VARIANT v; tt_VariantInit(&v);
            if (a->get_member(ascii_to_u16(s1), &v)) a->set_member(ascii_to_u16(s2), v, false);
            tt_VariantClear(&v);
        }
        for (size_t i = 0; i < add; i++) {
            char s2[32]; snprintf(s2, sizeof s2, "%zu", i);
            a->set_member(ascii_to_u16(s2), args[i], false);
        }
        script_arr_set_len(a, len + add);
        a->Release();
        if (out) script_set_number(out, (double)(len + add));
        return S_OK;
    }
    case JSB_ARR_JOIN:
    case JSB_ARR_TOSTRING: {
        auto *a = get_this_sd();
        if (bid == JSB_ARR_TOSTRING && (!a || a->kind() != u"Array")) {
            if (a) a->Release();
            return (HRESULT)0x800A13A7u; /* TypeError: Array object expected */
        }
        if (!out) { if (a) a->Release(); return S_OK; }
        if (!a) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(u""); return S_OK; }
        std::u16string sep = (bid == JSB_ARR_JOIN && !args.empty() && args[0].vt != VT_EMPTY) ? arg_str(0) : u",";
        size_t len = script_arr_len(a);
        std::u16string res;
        for (size_t i = 0; i < len && i < 10000; i++) {
            if (i > 0) res.append(sep);
            char ib[32]; snprintf(ib, sizeof ib, "%zu", i);
            VARIANT v; tt_VariantInit(&v);
            if (a->get_member(ascii_to_u16(ib), &v) && v.vt != VT_EMPTY && v.vt != VT_NULL)
                res.append(script_to_string(v, false));
            tt_VariantClear(&v);
        }
        a->Release();
        out->vt = VT_BSTR; out->bstrVal = alloc_bstr(res);
        return S_OK;
    }
    case JSB_ARR_SLICE: {
        if (!out) return S_OK;
        auto *a = get_this_sd();
        auto *r = script_make_js_obj(st, u"Array");
        if (!r) { if (a) a->Release(); return E_OUTOFMEMORY; }
        size_t len = a ? script_arr_len(a) : 0;
        int64_t s = !args.empty() ? (int64_t)script_to_int32(arg_num(0, 0.0)) : 0;
        int64_t e = (args.size() >= 2 && args[1].vt != VT_EMPTY) ? (int64_t)script_to_int32(arg_num(1, (double)len)) : (int64_t)len;
        if (s < 0) s = std::max<int64_t>(0, (int64_t)len + s);
        if (e < 0) e = std::max<int64_t>(0, (int64_t)len + e);
        if (s > (int64_t)len) s = (int64_t)len;
        if (e > (int64_t)len) e = (int64_t)len;
        size_t n = 0;
        for (int64_t i = s; i < e && a && n < SCRIPT_ARR_LOOP_CAP; i++) {
            char sk[32], dk[32]; snprintf(sk, sizeof sk, "%lld", (long long)i); snprintf(dk, sizeof dk, "%zu", n++);
            VARIANT v; tt_VariantInit(&v);
            if (a->get_member(ascii_to_u16(sk), &v)) r->set_member(ascii_to_u16(dk), v, false);
            tt_VariantClear(&v);
        }
        script_arr_set_len(r, n);
        if (a) a->Release();
        out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(r);
        return S_OK;
    }
    case JSB_ARR_REVERSE: {
        auto *a = get_this_sd();
        if (!a) return S_OK;
        size_t len = script_arr_len(a);
        size_t half = std::min(len / 2, SCRIPT_ARR_LOOP_CAP);
        for (size_t i = 0; i < half; i++) {
            char k1[32], k2[32]; snprintf(k1, sizeof k1, "%zu", i); snprintf(k2, sizeof k2, "%zu", len - 1 - i);
            VARIANT v1, v2; tt_VariantInit(&v1); tt_VariantInit(&v2);
            bool h1 = a->get_member(ascii_to_u16(k1), &v1);
            bool h2 = a->get_member(ascii_to_u16(k2), &v2);
            if (h2) a->set_member(ascii_to_u16(k1), v2, false); else a->delete_member(ascii_to_u16(k1));
            if (h1) a->set_member(ascii_to_u16(k2), v1, false); else a->delete_member(ascii_to_u16(k2));
            tt_VariantClear(&v1); tt_VariantClear(&v2);
        }
        if (out) { a->AddRef(); out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(a); }
        a->Release();
        return S_OK;
    }
    case JSB_ARR_CONCAT: {
        if (!out) return S_OK;
        auto *a = get_this_sd();
        auto *r = script_make_js_obj(st, u"Array");
        if (!r) { if (a) a->Release(); return E_OUTOFMEMORY; }
        size_t n = 0;
        auto append_arr = [&](ScriptDispatchObj *src) {
            size_t sl = script_arr_len(src);
            for (size_t i = 0; i < sl && n < SCRIPT_ARR_LOOP_CAP; i++) {
                char sk[32], dk[32]; snprintf(sk, sizeof sk, "%zu", i); snprintf(dk, sizeof dk, "%zu", n++);
                VARIANT v; tt_VariantInit(&v);
                if (src->get_member(ascii_to_u16(sk), &v)) r->set_member(ascii_to_u16(dk), v, false);
                tt_VariantClear(&v);
            }
        };
        if (a) { append_arr(a); a->Release(); }
        for (const auto &v : args) {
            bool pushed = false;
            if (v.vt == VT_DISPATCH && v.pdispVal) {
                void *raw = nullptr;
                if (SUCCEEDED(v.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                    auto *sd = static_cast<ScriptDispatchObj *>(raw);
                    if (sd->kind() == u"Array") { append_arr(sd); pushed = true; }
                    sd->Release();
                }
            }
            if (!pushed) {
                char dk[32]; snprintf(dk, sizeof dk, "%zu", n++);
                r->set_member(ascii_to_u16(dk), v, false);
            }
        }
        script_arr_set_len(r, n);
        out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(r);
        return S_OK;
    }
    case JSB_ARR_SORT: {
        auto *a = get_this_sd();
        if (!a) return S_OK;
        size_t len = script_arr_len(a);
        std::vector<std::pair<std::u16string, VARIANT>> items;
        for (size_t i = 0; i < len && i < 4096; i++) {
            char sk[32]; snprintf(sk, sizeof sk, "%zu", i);
            VARIANT v; tt_VariantInit(&v);
            a->get_member(ascii_to_u16(sk), &v);
            items.push_back({ script_to_string(v, false), v });
        }
        std::stable_sort(items.begin(), items.end(), [](const auto &x, const auto &y) { return x.first < y.first; });
        for (size_t i = 0; i < items.size(); i++) {
            char dk[32]; snprintf(dk, sizeof dk, "%zu", i);
            a->set_member(ascii_to_u16(dk), items[i].second, false);
            tt_VariantClear(&items[i].second);
        }
        if (out) { a->AddRef(); out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(a); }
        a->Release();
        return S_OK;
    }
    case JSB_ARR_INDEXOF:
    case JSB_ARR_LASTINDEXOF: {
        if (!out) return S_OK;
        auto *a = get_this_sd();
        LONG found = -1;
        if (a && !args.empty()) {
            size_t len = std::min(script_arr_len(a), SCRIPT_ARR_LOOP_CAP);
            if (bid == JSB_ARR_INDEXOF) {
                for (size_t i = 0; i < len; i++) {
                    char sk[32]; snprintf(sk, sizeof sk, "%zu", i);
                    VARIANT v; tt_VariantInit(&v);
                    bool h = a->get_member(ascii_to_u16(sk), &v);
                    if (h && script_strict_eq(v, args[0])) { found = (LONG)i; tt_VariantClear(&v); break; }
                    tt_VariantClear(&v);
                }
            } else {
                for (size_t i = len; i > 0; i--) {
                    char sk[32]; snprintf(sk, sizeof sk, "%zu", i - 1);
                    VARIANT v; tt_VariantInit(&v);
                    bool h = a->get_member(ascii_to_u16(sk), &v);
                    if (h && script_strict_eq(v, args[0])) { found = (LONG)(i - 1); tt_VariantClear(&v); break; }
                    tt_VariantClear(&v);
                }
            }
        }
        if (a) a->Release();
        out->vt = VT_I4; out->lVal = found;
        return S_OK;
    }
    case JSB_ARR_SPLICE: {
        auto *a = get_this_sd();
        auto *rem = script_make_js_obj(st, u"Array");
        if (!rem) { if (a) a->Release(); return E_OUTOFMEMORY; }
        if (a) {
            size_t len = std::min(script_arr_len(a), SCRIPT_ARR_LOOP_CAP);
            int64_t start = !args.empty() ? (int64_t)script_to_int32(arg_num(0, 0.0)) : 0;
            if (start < 0) start = std::max<int64_t>(0, (int64_t)len + start);
            if (start > (int64_t)len) start = (int64_t)len;
            int64_t delc = (args.size() >= 2) ? (int64_t)script_to_int32(arg_num(1, 0.0)) : ((int64_t)len - start);
            if (delc < 0) delc = 0;
            if (start + delc > (int64_t)len) delc = (int64_t)len - start;
            std::vector<VARIANT> tail;
            for (int64_t i = 0; i < delc; i++) {
                char sk[32], dk[32]; snprintf(sk, sizeof sk, "%lld", (long long)(start + i)); snprintf(dk, sizeof dk, "%lld", (long long)i);
                VARIANT v; tt_VariantInit(&v);
                if (a->get_member(ascii_to_u16(sk), &v)) rem->set_member(ascii_to_u16(dk), v, false);
                tt_VariantClear(&v);
            }
            script_arr_set_len(rem, (size_t)delc);
            for (size_t i = (size_t)(start + delc); i < len; i++) {
                char sk[32]; snprintf(sk, sizeof sk, "%zu", i);
                VARIANT v; tt_VariantInit(&v);
                a->get_member(ascii_to_u16(sk), &v);
                tail.push_back(v);
            }
            size_t ins = args.size() > 2 ? args.size() - 2 : 0;
            size_t pos = (size_t)start;
            for (size_t i = 0; i < ins; i++) {
                char dk[32]; snprintf(dk, sizeof dk, "%zu", pos++);
                a->set_member(ascii_to_u16(dk), args[2 + i], false);
            }
            for (auto &tv : tail) {
                char dk[32]; snprintf(dk, sizeof dk, "%zu", pos++);
                a->set_member(ascii_to_u16(dk), tv, false);
                tt_VariantClear(&tv);
            }
            for (size_t i = pos; i < len; i++) {
                char dk[32]; snprintf(dk, sizeof dk, "%zu", i);
                a->delete_member(ascii_to_u16(dk));
            }
            script_arr_set_len(a, pos);
            a->Release();
        }
        if (out) { out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(rem); }
        else rem->Release();
        return S_OK;
    }

    case JSB_STR_FROMCHARCODE: {
        if (!out) return S_OK;
        std::u16string r;
        for (size_t i = 0; i < args.size(); i++) r.push_back((char16_t)(script_to_uint32(arg_num(i, 0.0)) & 0xFFFFu));
        out->vt = VT_BSTR; out->bstrVal = alloc_bstr(r);
        return S_OK;
    }
    case JSB_STR_CHARAT:
    case JSB_STR_CHARCODEAT:
    case JSB_STR_INDEXOF:
    case JSB_STR_LASTINDEXOF:
    case JSB_STR_SUBSTRING:
    case JSB_STR_SUBSTR:
    case JSB_STR_SLICE:
    case JSB_STR_SPLIT:
    case JSB_STR_TOLOWER:
    case JSB_STR_TOUPPER:
    case JSB_STR_TRIM:
    case JSB_STR_CONCAT:
    case JSB_STR_TOSTRING:
    case JSB_STR_VALUEOF:
    case JSB_STR_REPLACE:
    case JSB_STR_LOCALECOMPARE:
    case JSB_STR_HTML:
    case JSB_STR_MATCH:
    case JSB_STR_SEARCH: {
        if (bid == JSB_STR_TOSTRING || bid == JSB_STR_VALUEOF) {
            bool is_str = (this_val && this_val->vt == VT_BSTR);
            if (!is_str) {
                auto *sd = get_this_sd();
                if (sd) { is_str = (sd->kind() == u"String"); sd->Release(); }
            }
            if (!is_str) return (HRESULT)0x800A138Du; /* TypeError: String expected */
        }
        if (!out) return S_OK;
        std::u16string s = this_val ? script_to_string(*this_val, false) : u"";
        if (bid == JSB_STR_TOSTRING || bid == JSB_STR_VALUEOF) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(s); return S_OK; }
        if (bid == JSB_STR_HTML) {
            std::u16string m = fn ? fn->proc_name_copy() : u"";
            std::u16string r;
            if (m == u"anchor") r = u"<A NAME=\"" + arg_str(0, u"undefined") + u"\">" + s + u"</A>";
            else if (m == u"link") r = u"<A HREF=\"" + arg_str(0, u"undefined") + u"\">" + s + u"</A>";
            else if (m == u"fontcolor") r = u"<FONT COLOR=\"" + arg_str(0, u"undefined") + u"\">" + s + u"</FONT>";
            else if (m == u"fontsize") r = u"<FONT SIZE=\"" + arg_str(0, u"undefined") + u"\">" + s + u"</FONT>";
            else if (m == u"big") r = u"<BIG>" + s + u"</BIG>";
            else if (m == u"blink") r = u"<BLINK>" + s + u"</BLINK>";
            else if (m == u"bold") r = u"<B>" + s + u"</B>";
            else if (m == u"fixed") r = u"<TT>" + s + u"</TT>";
            else if (m == u"italics") r = u"<I>" + s + u"</I>";
            else if (m == u"small") r = u"<SMALL>" + s + u"</SMALL>";
            else if (m == u"strike") r = u"<STRIKE>" + s + u"</STRIKE>";
            else if (m == u"sub") r = u"<SUB>" + s + u"</SUB>";
            else if (m == u"sup") r = u"<SUP>" + s + u"</SUP>";
            else r = s;
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(r);
            return S_OK;
        }
        if (bid == JSB_STR_SEARCH) {
            std::u16string pat = args.empty() ? u"" : arg_str(0);
            size_t f = s.find(pat);
            out->vt = VT_I4; out->lVal = (f == std::u16string::npos) ? -1 : (LONG)f;
            return S_OK;
        }
        if (bid == JSB_STR_MATCH) {
            std::u16string pat = args.empty() ? u"" : arg_str(0);
            size_t f = s.find(pat);
            if (f == std::u16string::npos) { out->vt = VT_NULL; return S_OK; }
            auto *a = script_make_js_obj(st, u"Array");
            if (!a) return E_OUTOFMEMORY;
            VARIANT mv; tt_VariantInit(&mv); mv.vt = VT_BSTR; mv.bstrVal = alloc_bstr(pat);
            a->set_member(u"0", mv, false);
            tt_VariantClear(&mv);
            script_arr_set_len(a, 1);
            VARIANT iv; tt_VariantInit(&iv); iv.vt = VT_I4; iv.lVal = (LONG)f;
            a->set_member(u"index", iv, false);
            out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(a);
            return S_OK;
        }
        if (bid == JSB_STR_CHARAT) {
            int32_t idx = !args.empty() ? script_to_int32(arg_num(0, 0.0)) : 0;
            std::u16string r = (idx >= 0 && (size_t)idx < s.size()) ? s.substr((size_t)idx, 1) : u"";
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(r);
            return S_OK;
        }
        if (bid == JSB_STR_CHARCODEAT) {
            int32_t idx = !args.empty() ? script_to_int32(arg_num(0, 0.0)) : 0;
            if (idx >= 0 && (size_t)idx < s.size()) { out->vt = VT_I4; out->lVal = (LONG)s[(size_t)idx]; }
            else script_set_number(out, NAN);
            return S_OK;
        }
        if (bid == JSB_STR_INDEXOF || bid == JSB_STR_LASTINDEXOF) {
            std::u16string needle = arg_str(0, u"undefined");
            if (bid == JSB_STR_INDEXOF) {
                int32_t pos = args.size() >= 2 ? script_to_int32(arg_num(1, 0.0)) : 0;
                if (pos < 0) pos = 0;
                size_t f = ((size_t)pos <= s.size()) ? s.find(needle, (size_t)pos) : std::u16string::npos;
                out->vt = VT_I4; out->lVal = (f == std::u16string::npos) ? -1 : (LONG)f;
            } else {
                size_t pos = args.size() >= 2 ? (size_t)std::max<int32_t>(0, script_to_int32(arg_num(1, (double)s.size()))) : s.size();
                size_t f = s.rfind(needle, pos);
                out->vt = VT_I4; out->lVal = (f == std::u16string::npos) ? -1 : (LONG)f;
            }
            return S_OK;
        }
        if (bid == JSB_STR_SUBSTRING) {
            int64_t a = !args.empty() ? (int64_t)script_to_int32(arg_num(0, 0.0)) : 0;
            int64_t b = (args.size() >= 2 && args[1].vt != VT_EMPTY) ? (int64_t)script_to_int32(arg_num(1, (double)s.size())) : (int64_t)s.size();
            a = std::max<int64_t>(0, std::min<int64_t>(a, (int64_t)s.size()));
            b = std::max<int64_t>(0, std::min<int64_t>(b, (int64_t)s.size()));
            if (a > b) std::swap(a, b);
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(s.substr((size_t)a, (size_t)(b - a)));
            return S_OK;
        }
        if (bid == JSB_STR_SUBSTR) {
            int64_t a = !args.empty() ? (int64_t)script_to_int32(arg_num(0, 0.0)) : 0;
            if (a < 0) a = std::max<int64_t>(0, (int64_t)s.size() + a);
            int64_t n = (args.size() >= 2 && args[1].vt != VT_EMPTY) ? (int64_t)script_to_int32(arg_num(1, (double)s.size())) : ((int64_t)s.size() - a);
            if (a >= (int64_t)s.size() || n <= 0) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(u""); }
            else { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(s.substr((size_t)a, (size_t)std::min<int64_t>(n, (int64_t)s.size() - a))); }
            return S_OK;
        }
        if (bid == JSB_STR_SLICE) {
            int64_t a = !args.empty() ? (int64_t)script_to_int32(arg_num(0, 0.0)) : 0;
            int64_t b = (args.size() >= 2 && args[1].vt != VT_EMPTY) ? (int64_t)script_to_int32(arg_num(1, (double)s.size())) : (int64_t)s.size();
            if (a < 0) a = std::max<int64_t>(0, (int64_t)s.size() + a);
            if (b < 0) b = std::max<int64_t>(0, (int64_t)s.size() + b);
            a = std::min<int64_t>(a, (int64_t)s.size());
            b = std::min<int64_t>(b, (int64_t)s.size());
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(a < b ? s.substr((size_t)a, (size_t)(b - a)) : u"");
            return S_OK;
        }
        if (bid == JSB_STR_SPLIT) {
            auto *arr = script_make_js_obj(st, u"Array");
            if (!arr) return E_OUTOFMEMORY;
            size_t n = 0;
            size_t lim = (args.size() >= 2 && args[1].vt != VT_EMPTY) ? (size_t)script_to_uint32(arg_num(1, 0xFFFFFFFF)) : 0xFFFFFFFFu;
            if (args.empty() || args[0].vt == VT_EMPTY) {
                if (lim > 0) { VARIANT sv; tt_VariantInit(&sv); sv.vt = VT_BSTR; sv.bstrVal = alloc_bstr(s); arr->set_member(u"0", sv, false); tt_VariantClear(&sv); n = 1; }
            } else {
                std::u16string sep = arg_str(0);
                if (sep.empty()) {
                    for (size_t i = 0; i < s.size() && n < lim; i++) {
                        char dk[32]; snprintf(dk, sizeof dk, "%zu", n++);
                        VARIANT sv; tt_VariantInit(&sv); sv.vt = VT_BSTR; sv.bstrVal = alloc_bstr(s.substr(i, 1));
                        arr->set_member(ascii_to_u16(dk), sv, false); tt_VariantClear(&sv);
                    }
                } else {
                    size_t pos = 0;
                    while (n < lim) {
                        size_t f = s.find(sep, pos);
                        std::u16string part = (f == std::u16string::npos) ? s.substr(pos) : s.substr(pos, f - pos);
                        char dk[32]; snprintf(dk, sizeof dk, "%zu", n++);
                        VARIANT sv; tt_VariantInit(&sv); sv.vt = VT_BSTR; sv.bstrVal = alloc_bstr(part);
                        arr->set_member(ascii_to_u16(dk), sv, false); tt_VariantClear(&sv);
                        if (f == std::u16string::npos) break;
                        pos = f + sep.size();
                    }
                }
            }
            script_arr_set_len(arr, n);
            out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(arr);
            return S_OK;
        }
        if (bid == JSB_STR_TOLOWER) {
            for (char16_t &c : s) if (c >= 'A' && c <= 'Z') c = (char16_t)(c + 32);
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(s); return S_OK;
        }
        if (bid == JSB_STR_TOUPPER) {
            for (char16_t &c : s) if (c >= 'a' && c <= 'z') c = (char16_t)(c - 32);
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(s); return S_OK;
        }
        if (bid == JSB_STR_TRIM) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(script_trim(s)); return S_OK; }
        if (bid == JSB_STR_CONCAT) {
            for (size_t i = 0; i < args.size(); i++) s.append(arg_str(i));
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(s); return S_OK;
        }
        if (bid == JSB_STR_REPLACE) {
            std::u16string pat = arg_str(0, u"undefined"), rep = arg_str(1, u"undefined");
            size_t f = s.find(pat);
            if (f != std::u16string::npos) s.replace(f, pat.size(), rep);
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(s); return S_OK;
        }
        if (bid == JSB_STR_LOCALECOMPARE) {
            std::u16string b = arg_str(0, u"undefined");
            out->vt = VT_I4;
            out->lVal = (s < b) ? -1 : (s > b) ? 1 : 0;
            return S_OK;
        }
        return S_OK;
    }

    case JSB_NUM_TOSTRING:
    case JSB_NUM_VALUEOF:
    case JSB_NUM_TOFIXED:
    case JSB_NUM_TOEXPONENTIAL:
    case JSB_NUM_TOPRECISION:
    case JSB_NUM_TOLOCALESTR: {
        bool is_num = (this_val && script_is_numeric_vt(this_val->vt));
        if (!is_num) {
            auto *sd = get_this_sd();
            if (sd) { is_num = (sd->kind() == u"Number"); sd->Release(); }
        }
        if (!is_num) return (HRESULT)0x800A1389u; /* TypeError: Number expected */
        double d = 0.0;
        if (this_val) script_to_number(*this_val, &d, false);
        if (bid == JSB_NUM_VALUEOF) { if (out) script_set_number(out, d); return S_OK; }
        if (bid == JSB_NUM_TOFIXED) {
            double dv = (!args.empty() && args[0].vt != VT_EMPTY) ? arg_num(0, 0.0) : 0.0;
            if (std::isnan(dv)) dv = 0.0;
            else dv = std::trunc(dv);
            if (!std::isfinite(dv) || dv < 0.0 || dv > 20.0) return (HRESULT)0x800A13A2u; /* RangeError */
            int dig = (int)dv;
            if (!out) return S_OK;
            if (!std::isfinite(d) || fabs(d) >= 1e21) { VARIANT nv; script_set_number(&nv, d); out->vt = VT_BSTR; out->bstrVal = alloc_bstr(script_to_string(nv, false)); return S_OK; }
            char buf[128]; snprintf(buf, sizeof buf, "%.*f", dig, d);
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(ascii_to_u16(buf));
            return S_OK;
        }
        if (bid == JSB_NUM_TOEXPONENTIAL) {
            int dig = -1;
            if (!args.empty() && args[0].vt != VT_EMPTY) {
                double dv = arg_num(0, 0.0);
                if (std::isnan(dv)) dv = 0.0;
                else dv = std::trunc(dv);
                if (!std::isfinite(dv) || dv < 0.0 || dv > 20.0) return (HRESULT)0x800A13A2u;
                dig = (int)dv;
            }
            if (!out) return S_OK;
            if (!std::isfinite(d)) { VARIANT nv; script_set_number(&nv, d); out->vt = VT_BSTR; out->bstrVal = alloc_bstr(script_to_string(nv, false)); return S_OK; }
            char buf[128];
            if (dig < 0) snprintf(buf, sizeof buf, "%e", d);
            else snprintf(buf, sizeof buf, "%.*e", dig, d);
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(ascii_to_u16(buf));
            return S_OK;
        }
        if (bid == JSB_NUM_TOPRECISION) {
            if (!args.empty() && args[0].vt != VT_EMPTY) {
                double dv = arg_num(0, 0.0);
                if (!std::isfinite(dv)) return (HRESULT)0x800A13A3u;
                dv = std::trunc(dv);
                if (dv < 1.0 || dv > 21.0) return (HRESULT)0x800A13A3u; /* RangeError */
                int p = (int)dv;
                if (!out) return S_OK;
                if (!std::isfinite(d)) { VARIANT nv; script_set_number(&nv, d); out->vt = VT_BSTR; out->bstrVal = alloc_bstr(script_to_string(nv, false)); return S_OK; }
                char buf[128]; snprintf(buf, sizeof buf, "%.*g", p, d);
                out->vt = VT_BSTR; out->bstrVal = alloc_bstr(ascii_to_u16(buf));
                return S_OK;
            }
            if (!out) return S_OK;
            VARIANT nv; script_set_number(&nv, d);
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(script_to_string(nv, false));
            return S_OK;
        }
        if (bid == JSB_NUM_TOLOCALESTR) {
            if (!out) return S_OK;
            if (!std::isfinite(d) || fabs(d) >= 1e21) { VARIANT nv; script_set_number(&nv, d); out->vt = VT_BSTR; out->bstrVal = alloc_bstr(script_to_string(nv, false)); return S_OK; }
            char buf[128]; snprintf(buf, sizeof buf, "%.2f", d);
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(ascii_to_u16(buf));
            return S_OK;
        }
        if (!out) return S_OK;
        int radix = 10;
        if (!args.empty() && args[0].vt != VT_EMPTY) {
            double rv = arg_num(0, 10.0);
            if (!std::isfinite(rv)) return (HRESULT)0x800A13A5u;
            rv = std::trunc(rv);
            if (rv < 2.0 || rv > 36.0) return (HRESULT)0x800A13A5u;
            radix = (int)rv;
        }
        if (radix == 10 || !std::isfinite(d)) {
            VARIANT nv; script_set_number(&nv, d);
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(script_to_string(nv, false));
            return S_OK;
        }
        bool neg = d < 0.0;
        double tr = fabs(std::trunc(d));
        if (!(tr < 18446744073709551616.0)) {
            VARIANT nv; script_set_number(&nv, d);
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(script_to_string(nv, false));
            return S_OK;
        }
        uint64_t u = (uint64_t)tr;
        static const char *digs = "0123456789abcdefghijklmnopqrstuvwxyz";
        std::string r;
        if (u == 0) r = "0";
        else { while (u > 0) { r.push_back(digs[u % (uint64_t)radix]); u /= (uint64_t)radix; } std::reverse(r.begin(), r.end()); }
        if (neg) r.insert(r.begin(), '-');
        out->vt = VT_BSTR; out->bstrVal = alloc_bstr(ascii_to_u16(r.c_str()));
        return S_OK;
    }
    case JSB_BOOL_TOSTRING:
    case JSB_BOOL_VALUEOF: {
        bool is_b = false;
        bool bv = false;
        if (this_val && this_val->vt == VT_BOOL) {
            is_b = true;
            bv = (this_val->boolVal != VARIANT_FALSE);
        } else {
            auto *sd = get_this_sd();
            if (sd) {
                if (sd->kind() == u"Boolean") {
                    is_b = true;
                    VARIANT pv; tt_VariantInit(&pv);
                    if (sd->get_prim(&pv)) {
                        bv = (pv.vt == VT_BOOL && pv.boolVal != VARIANT_FALSE);
                        tt_VariantClear(&pv);
                    }
                }
                sd->Release();
            }
        }
        if (!is_b) return (HRESULT)0x800A1392u; /* TypeError: Boolean expected */
        if (out) {
            if (bid == JSB_BOOL_TOSTRING) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(bv ? u"true" : u"false"); }
            else { out->vt = VT_BOOL; out->boolVal = bv ? VARIANT_TRUE : VARIANT_FALSE; }
        }
        return S_OK;
    }
    case JSB_ERR_TOSTRING: {
        if (!out) return S_OK;
        std::u16string nm = u"Error", msg;
        if (auto *sd = get_this_sd()) {
            VARIANT v; tt_VariantInit(&v);
            if (sd->get_member(u"name", &v) && v.vt != VT_EMPTY) nm = script_to_string(v, false);
            tt_VariantClear(&v);
            if (sd->get_member(u"message", &v) && v.vt != VT_EMPTY) msg = script_to_string(v, false);
            tt_VariantClear(&v);
            sd->Release();
        }
        std::u16string res = msg.empty() ? nm : (nm + u": " + msg);
        out->vt = VT_BSTR; out->bstrVal = alloc_bstr(res);
        return S_OK;
    }
    case JSB_DATE_UTC: {
        double y = arg_num(0, NAN), m = arg_num(1, NAN);
        double d = args.size() >= 3 ? arg_num(2, 1.0) : 1.0;
        double H = args.size() >= 4 ? arg_num(3, 0.0) : 0.0;
        double M = args.size() >= 5 ? arg_num(4, 0.0) : 0.0;
        double S = args.size() >= 6 ? arg_num(5, 0.0) : 0.0;
        double MS = args.size() >= 7 ? arg_num(6, 0.0) : 0.0;
        if (std::isfinite(y) && trunc(y) >= 0 && trunc(y) <= 99) y = 1900.0 + trunc(y);
        if (out) script_set_number(out, script_utc_from_parts(y, m, d, H, M, S, MS));
        return S_OK;
    }
    case JSB_DATE_PARSE: {
        if (out) script_set_number(out, NAN);
        return S_OK;
    }
    case JSB_DATE_GETTIME:
    case JSB_DATE_VALUEOF:
    case JSB_DATE_TOSTRING:
    case JSB_DATE_TOUTCSTRING:
    case JSB_DATE_TODATESTRING:
    case JSB_DATE_TOTIMESTRING:
    case JSB_DATE_TOLOCALESTR:
    case JSB_DATE_TOLOCALEDATESTR:
    case JSB_DATE_TOLOCALETIMESTR:
    case JSB_DATE_GETFULLYEAR:
    case JSB_DATE_GETUTCFULLYEAR:
    case JSB_DATE_GETYEAR:
    case JSB_DATE_GETMONTH:
    case JSB_DATE_GETUTCMONTH:
    case JSB_DATE_GETDATE:
    case JSB_DATE_GETUTCDATE:
    case JSB_DATE_GETDAY:
    case JSB_DATE_GETUTCDAY:
    case JSB_DATE_GETHOURS:
    case JSB_DATE_GETUTCHOURS:
    case JSB_DATE_GETMINUTES:
    case JSB_DATE_GETUTCMINUTES:
    case JSB_DATE_GETSECONDS:
    case JSB_DATE_GETUTCSECONDS:
    case JSB_DATE_GETMS:
    case JSB_DATE_GETUTCMS:
    case JSB_DATE_GETTZOFFSET:
    case JSB_DATE_SETTIME:
    case JSB_DATE_SETMS:
    case JSB_DATE_SETUTCMS:
    case JSB_DATE_SETSEC:
    case JSB_DATE_SETUTCSEC:
    case JSB_DATE_SETMIN:
    case JSB_DATE_SETUTCMIN:
    case JSB_DATE_SETHOURS:
    case JSB_DATE_SETUTCHOURS:
    case JSB_DATE_SETDATE:
    case JSB_DATE_SETUTCDATE:
    case JSB_DATE_SETMONTH:
    case JSB_DATE_SETUTCMONTH:
    case JSB_DATE_SETFULLYEAR:
    case JSB_DATE_SETUTCFULLYEAR:
    case JSB_DATE_SETYEAR: {
        auto *sd = get_this_sd();
        if (!sd || sd->kind() != u"Date") {
            if (sd) sd->Release();
            return (HRESULT)0x800A138Eu; /* TypeError: Date object expected */
        }
        double ms = sd->date_ms();
        bool is_utc = (bid == JSB_DATE_TOUTCSTRING || bid == JSB_DATE_GETUTCFULLYEAR || bid == JSB_DATE_GETUTCMONTH ||
                       bid == JSB_DATE_GETUTCDATE || bid == JSB_DATE_GETUTCDAY || bid == JSB_DATE_GETUTCHOURS ||
                       bid == JSB_DATE_GETUTCMINUTES || bid == JSB_DATE_GETUTCSECONDS || bid == JSB_DATE_GETUTCMS ||
                       bid == JSB_DATE_SETUTCMS || bid == JSB_DATE_SETUTCSEC || bid == JSB_DATE_SETUTCMIN ||
                       bid == JSB_DATE_SETUTCHOURS || bid == JSB_DATE_SETUTCDATE || bid == JSB_DATE_SETUTCMONTH ||
                       bid == JSB_DATE_SETUTCFULLYEAR);
        if (bid == JSB_DATE_GETTIME || bid == JSB_DATE_VALUEOF) {
            sd->Release();
            if (out) script_set_number(out, ms);
            return S_OK;
        }
        if (bid == JSB_DATE_GETTZOFFSET) {
            sd->Release();
            if (out) script_set_number(out, std::isfinite(ms) ? (-script_local_offset_ms(ms) / 60000.0) : NAN);
            return S_OK;
        }
        if (bid == JSB_DATE_SETTIME || bid == JSB_DATE_SETYEAR) {
            if (args.empty()) { sd->Release(); return (HRESULT)0x800A01C1u; /* E_ARG_NOT_OPT */ }
            if (bid == JSB_DATE_SETTIME) {
                double nms = script_time_clip(arg_num(0, NAN));
                sd->set_date_ms(nms);
                sd->Release();
                if (out) script_set_number(out, nms);
                return S_OK;
            }
            int y, mon, mday, wday, H, M, S, MS;
            double ny = arg_num(0, NAN);
            double nms = NAN;
            if (std::isfinite(ny)) {
                double yi = trunc(ny);
                if (yi >= 0 && yi <= 99) yi += 1900.0;
                if (!script_date_parts(ms, false, &y, &mon, &mday, &wday, &H, &M, &S, &MS)) {
                    mon = 0; mday = 1; H = M = S = MS = 0;
                }
                nms = script_local_to_utc(script_utc_from_parts(yi, mon, mday, H, M, S, MS));
            }
            sd->set_date_ms(nms);
            sd->Release();
            if (out) script_set_number(out, nms);
            return S_OK;
        }
        int y = 0, mon = 0, mday = 0, wday = 0, H = 0, M = 0, S = 0, MS = 0;
        bool valid = script_date_parts(ms, is_utc, &y, &mon, &mday, &wday, &H, &M, &S, &MS);
        if (bid >= JSB_DATE_SETMS && bid <= JSB_DATE_SETUTCFULLYEAR) {
            double nms = NAN;
            if (args.empty()) {
                nms = NAN;
            } else if (bid == JSB_DATE_SETFULLYEAR || bid == JSB_DATE_SETUTCFULLYEAR) {
                if (!valid) { y = 1970; mon = 0; mday = 1; H = M = S = MS = 0; }
                double ny = arg_num(0, NAN);
                double nm = args.size() >= 2 ? arg_num(1, NAN) : (double)mon;
                double nd = args.size() >= 3 ? arg_num(2, NAN) : (double)mday;
                double u = script_utc_from_parts(ny, nm, nd, H, M, S, MS);
                nms = is_utc ? u : script_local_to_utc(u);
            } else if (valid) {
                double dy = y, dm = mon, dd = mday, dH = H, dM = M, dS = S, dMS = MS;
                if (bid == JSB_DATE_SETMS || bid == JSB_DATE_SETUTCMS) { dMS = arg_num(0, NAN); }
                else if (bid == JSB_DATE_SETSEC || bid == JSB_DATE_SETUTCSEC) { dS = arg_num(0, NAN); if (args.size() >= 2) dMS = arg_num(1, NAN); }
                else if (bid == JSB_DATE_SETMIN || bid == JSB_DATE_SETUTCMIN) { dM = arg_num(0, NAN); if (args.size() >= 2) dS = arg_num(1, NAN); if (args.size() >= 3) dMS = arg_num(2, NAN); }
                else if (bid == JSB_DATE_SETHOURS || bid == JSB_DATE_SETUTCHOURS) { dH = arg_num(0, NAN); if (args.size() >= 2) dM = arg_num(1, NAN); if (args.size() >= 3) dS = arg_num(2, NAN); if (args.size() >= 4) dMS = arg_num(3, NAN); }
                else if (bid == JSB_DATE_SETDATE || bid == JSB_DATE_SETUTCDATE) { dd = arg_num(0, NAN); }
                else if (bid == JSB_DATE_SETMONTH || bid == JSB_DATE_SETUTCMONTH) { dm = arg_num(0, NAN); if (args.size() >= 2) dd = arg_num(1, NAN); }
                double u = script_utc_from_parts(dy, dm, dd, dH, dM, dS, dMS);
                nms = is_utc ? u : script_local_to_utc(u);
            }
            sd->set_date_ms(nms);
            sd->Release();
            if (out) script_set_number(out, nms);
            return S_OK;
        }
        sd->Release();
        if (!out) return S_OK;
        if (bid == JSB_DATE_TOSTRING || bid == JSB_DATE_TOUTCSTRING || bid == JSB_DATE_TODATESTRING ||
            bid == JSB_DATE_TOTIMESTRING || bid == JSB_DATE_TOLOCALESTR || bid == JSB_DATE_TOLOCALEDATESTR || bid == JSB_DATE_TOLOCALETIMESTR) {
            if (!valid) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(u"NaN"); return S_OK; }
            static const char *wdays[7] = { "Sun","Mon","Tue","Wed","Thu","Fri","Sat" };
            static const char *mons[12] = { "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec" };
            char buf[128];
            if (bid == JSB_DATE_TOUTCSTRING)
                snprintf(buf, sizeof buf, "%s, %d %s %04d %02d:%02d:%02d UTC", wdays[wday], mday, mons[mon], y, H, M, S);
            else if (bid == JSB_DATE_TODATESTRING || bid == JSB_DATE_TOLOCALEDATESTR)
                snprintf(buf, sizeof buf, "%s %s %d %04d", wdays[wday], mons[mon], mday, y);
            else if (bid == JSB_DATE_TOTIMESTRING || bid == JSB_DATE_TOLOCALETIMESTR)
                snprintf(buf, sizeof buf, "%02d:%02d:%02d", H, M, S);
            else
                snprintf(buf, sizeof buf, "%s %s %d %02d:%02d:%02d UTC %04d", wdays[wday], mons[mon], mday, H, M, S, y);
            out->vt = VT_BSTR; out->bstrVal = alloc_bstr(ascii_to_u16(buf));
            return S_OK;
        }
        if (!valid) { script_set_number(out, NAN); return S_OK; }
        double r = NAN;
        switch (bid) {
        case JSB_DATE_GETFULLYEAR: case JSB_DATE_GETUTCFULLYEAR: r = (double)y; break;
        case JSB_DATE_GETYEAR: r = (y >= 1900 && y <= 1999) ? (double)(y - 1900) : (double)y; break;
        case JSB_DATE_GETMONTH: case JSB_DATE_GETUTCMONTH: r = (double)mon; break;
        case JSB_DATE_GETDATE: case JSB_DATE_GETUTCDATE: r = (double)mday; break;
        case JSB_DATE_GETDAY: case JSB_DATE_GETUTCDAY: r = (double)wday; break;
        case JSB_DATE_GETHOURS: case JSB_DATE_GETUTCHOURS: r = (double)H; break;
        case JSB_DATE_GETMINUTES: case JSB_DATE_GETUTCMINUTES: r = (double)M; break;
        case JSB_DATE_GETSECONDS: case JSB_DATE_GETUTCSECONDS: r = (double)S; break;
        case JSB_DATE_GETMS: case JSB_DATE_GETUTCMS: r = (double)MS; break;
        default: break;
        }
        script_set_number(out, r);
        return S_OK;
    }
    case JSB_RE_EXEC:
    case JSB_RE_TEST:
    case JSB_RE_TOSTRING: {
        auto *sd = get_this_sd();
        if (!sd || sd->kind() != u"RegExp") {
            if (sd) sd->Release();
            return (HRESULT)0x800A1398u; /* TypeError: RegExp expected */
        }
        sd->Release();
        if (out) {
            if (bid == JSB_RE_TEST) { out->vt = VT_BOOL; out->boolVal = VARIANT_FALSE; }
            else if (bid == JSB_RE_EXEC) { out->vt = VT_NULL; }
            else { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(u"//"); }
        }
        return S_OK;
    }
    case JSB_ENUM_ATEND: {
        auto *sd = get_this_sd();
        if (!sd || sd->kind() != u"Enumerator") { if (sd) sd->Release(); return (HRESULT)0x800A1397u; }
        bool e = sd->enum_at_end();
        sd->Release();
        if (out) { out->vt = VT_BOOL; out->boolVal = e ? VARIANT_TRUE : VARIANT_FALSE; }
        return S_OK;
    }
    case JSB_ENUM_ITEM: {
        auto *sd = get_this_sd();
        if (!sd || sd->kind() != u"Enumerator") { if (sd) sd->Release(); return (HRESULT)0x800A1397u; }
        if (out) (void)sd->enum_get_item(out);
        sd->Release();
        return S_OK;
    }
    case JSB_ENUM_MOVENEXT: {
        auto *sd = get_this_sd();
        if (!sd || sd->kind() != u"Enumerator") { if (sd) sd->Release(); return (HRESULT)0x800A1397u; }
        if (!sd->enum_at_end()) sd->enum_step_next(false);
        sd->Release();
        return S_OK;
    }
    case JSB_ENUM_MOVEFIRST: {
        auto *sd = get_this_sd();
        if (!sd || sd->kind() != u"Enumerator") { if (sd) sd->Release(); return (HRESULT)0x800A1397u; }
        sd->enum_step_next(true);
        sd->Release();
        return S_OK;
    }
    case JSB_VBS_ERR_CLEAR:
        if (st) {
            pthread_mutex_lock(&st->mu);
            st->err_number = 0; st->err_source.clear(); st->err_desc.clear(); st->err_help.clear(); st->err_help_ctx = 0;
            pthread_mutex_unlock(&st->mu);
        }
        return S_OK;
    case JSB_VBS_ERR_RAISE: {
        HRESULT sc = E_FAIL;
        std::u16string src = u"Microsoft VBScript runtime error", desc = u"Unknown runtime error", help;
        DWORD hctx = 0;
        if (!args.empty()) {
            double dv = 0.0; script_to_number(args[0], &dv, true);
            LONG cv = script_double_to_long(dv);
            sc = (cv > 0 && cv <= 0xFFFF) ? (HRESULT)(0x800A0000u | (uint32_t)cv) : (HRESULT)cv;
        }
        if (args.size() >= 2 && args[1].vt == VT_BSTR && args[1].bstrVal) safe_read_wstr(args[1].bstrVal, &src, true);
        if (args.size() >= 3 && args[2].vt == VT_BSTR && args[2].bstrVal) safe_read_wstr(args[2].bstrVal, &desc, true);
        if (args.size() >= 4 && args[3].vt == VT_BSTR && args[3].bstrVal) safe_read_wstr(args[3].bstrVal, &help, true);
        if (args.size() >= 5) { double dv = 0.0; script_to_number(args[4], &dv, true); hctx = (DWORD)script_double_to_long(dv); }
        return script_raise_error(st, sc, src, true, desc, true, help, hctx);
    }
    default:
        return S_OK;
    }
}

static bool script_vbs_const_lookup(const std::u16string &t, VARIANT *out)
{
    auto set_i2 = [&](SHORT v) { out->vt = VT_I2; out->iVal = v; return true; };
    auto set_i4 = [&](LONG v) { out->vt = VT_I4; out->lVal = v; return true; };
    auto set_str = [&](const char16_t *s) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(s); return true; };
    if (script_ieq(t, u"vbcrlf") || script_ieq(t, u"vbnewline")) return set_str(u"\r\n");
    if (script_ieq(t, u"vbcr")) return set_str(u"\r");
    if (script_ieq(t, u"vblf")) return set_str(u"\n");
    if (script_ieq(t, u"vbtab")) return set_str(u"\t");
    if (script_ieq(t, u"vbnullchar")) { out->vt = VT_BSTR; out->bstrVal = tt_SysAllocStringLen(reinterpret_cast<const WCHAR *>(u"\0"), 1); return true; }
    if (script_ieq(t, u"vbnullstring")) return set_str(u"");
    if (script_ieq(t, u"vbverticaltab")) return set_str(u"\v");
    if (script_ieq(t, u"vbformfeed")) return set_str(u"\f");
    if (script_ieq(t, u"vbback")) return set_str(u"\b");
    if (script_ieq(t, u"vbempty")) return set_i2(0);
    if (script_ieq(t, u"vbnull")) return set_i2(1);
    if (script_ieq(t, u"vbinteger")) return set_i2(2);
    if (script_ieq(t, u"vblong")) return set_i2(3);
    if (script_ieq(t, u"vbsingle")) return set_i2(4);
    if (script_ieq(t, u"vbdouble")) return set_i2(5);
    if (script_ieq(t, u"vbcurrency")) return set_i2(6);
    if (script_ieq(t, u"vbdate")) return set_i2(7);
    if (script_ieq(t, u"vbstring")) return set_i2(8);
    if (script_ieq(t, u"vbobject")) return set_i2(9);
    if (script_ieq(t, u"vberror")) return set_i2(10);
    if (script_ieq(t, u"vbboolean")) return set_i2(11);
    if (script_ieq(t, u"vbvariant")) return set_i2(12);
    if (script_ieq(t, u"vbdataobject")) return set_i2(13);
    if (script_ieq(t, u"vbdecimal")) return set_i2(14);
    if (script_ieq(t, u"vbbyte")) return set_i2(17);
    if (script_ieq(t, u"vbarray")) return set_i2(8192);
    if (script_ieq(t, u"vbbinarycompare")) return set_i2(0);
    if (script_ieq(t, u"vbtextcompare")) return set_i2(1);
    if (script_ieq(t, u"vbtrue")) return set_i2(-1);
    if (script_ieq(t, u"vbfalse")) return set_i2(0);
    if (script_ieq(t, u"vbusedefault")) return set_i2(-2);
    if (script_ieq(t, u"vbusesystemdayofweek")) return set_i2(0);
    if (script_ieq(t, u"vbsunday")) return set_i2(1);
    if (script_ieq(t, u"vbmonday")) return set_i2(2);
    if (script_ieq(t, u"vbtuesday")) return set_i2(3);
    if (script_ieq(t, u"vbwednesday")) return set_i2(4);
    if (script_ieq(t, u"vbthursday")) return set_i2(5);
    if (script_ieq(t, u"vbfriday")) return set_i2(6);
    if (script_ieq(t, u"vbsaturday")) return set_i2(7);
    if (script_ieq(t, u"vbusesystem")) return set_i2(0);
    if (script_ieq(t, u"vbfirstjan1")) return set_i2(1);
    if (script_ieq(t, u"vbfirstfourdays")) return set_i2(2);
    if (script_ieq(t, u"vbfirstfullweek")) return set_i2(3);
    if (script_ieq(t, u"vbgeneraldate")) return set_i2(0);
    if (script_ieq(t, u"vblongdate")) return set_i2(1);
    if (script_ieq(t, u"vbshortdate")) return set_i2(2);
    if (script_ieq(t, u"vblongtime")) return set_i2(3);
    if (script_ieq(t, u"vbshorttime")) return set_i2(4);
    if (script_ieq(t, u"vbobjecterror")) return set_i4((LONG)0x80040000u);
    if (script_ieq(t, u"vbblack")) return set_i4(0x000000);
    if (script_ieq(t, u"vbred")) return set_i4(0x0000FF);
    if (script_ieq(t, u"vbgreen")) return set_i4(0x00FF00);
    if (script_ieq(t, u"vbyellow")) return set_i4(0x00FFFF);
    if (script_ieq(t, u"vbblue")) return set_i4(0xFF0000);
    if (script_ieq(t, u"vbmagenta")) return set_i4(0xFF00FF);
    if (script_ieq(t, u"vbcyan")) return set_i4(0xFFFF00);
    if (script_ieq(t, u"vbwhite")) return set_i4(0xFFFFFF);
    return false;
}

static bool script_eval_vbs_builtin(ScriptDispatchObj *scope, const std::shared_ptr<ScriptRuntimeState> &st,
                                    const std::u16string &name, const std::vector<VARIANT> &args,
                                    VARIANT *out, HRESULT *hr_out, int depth)
{
    *hr_out = S_OK;
    auto a_num = [&](size_t i, double def = 0.0) -> double {
        if (i >= args.size() || args[i].vt == VT_ERROR) return def;
        double d = def; script_to_number(args[i], &d, true); return d;
    };
    auto a_str = [&](size_t i) -> std::u16string {
        if (i >= args.size() || args[i].vt == VT_ERROR) return u"";
        return script_to_string(args[i], true);
    };
    auto ret_bstr = [&](const std::u16string &s) { if (out) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(s); } return true; };
    auto ret_bool = [&](bool b) { if (out) { out->vt = VT_BOOL; out->boolVal = b ? VARIANT_TRUE : VARIANT_FALSE; } return true; };
    auto ret_i2 = [&](SHORT v) { if (out) { out->vt = VT_I2; out->iVal = v; } return true; };
    auto ret_i4 = [&](LONG v) { if (out) { out->vt = VT_I4; out->lVal = v; } return true; };
    auto ret_r8 = [&](double v) { if (out) { out->vt = VT_R8; out->dblVal = v; } return true; };
    auto ret_date = [&](double v) { if (out) { out->vt = VT_DATE; out->date = v; } return true; };
    auto vbs_err = [&](int code, const std::u16string &desc) {
        *hr_out = script_raise_error(st, (HRESULT)(0x800A0000u | (uint32_t)code), u"Microsoft VBScript runtime error", true, desc, true);
        return true;
    };

    if (script_ieq(name, u"getlocale")) {
        LCID l = 0x0409;
        if (st) { pthread_mutex_lock(&st->mu); l = st->lcid; pthread_mutex_unlock(&st->mu); }
        return ret_i4((LONG)l);
    }
    if (script_ieq(name, u"setlocale")) {
        LCID prev = 0x0409;
        if (st) {
            pthread_mutex_lock(&st->mu);
            prev = st->lcid;
            if (!args.empty()) st->lcid = (LCID)script_double_to_long(a_num(0, (double)prev));
            pthread_mutex_unlock(&st->mu);
        }
        return ret_i4((LONG)prev);
    }
    if (script_ieq(name, u"scriptengine")) return ret_bstr(u"VBScript");
    if (script_ieq(name, u"scriptenginemajorversion")) return ret_i4(5);
    if (script_ieq(name, u"scriptengineminorversion")) return ret_i4(8);
    if (script_ieq(name, u"scriptenginebuildversion")) return ret_i4(16384);

    if (script_ieq(name, u"isempty")) return ret_bool(!args.empty() && args[0].vt == VT_EMPTY);
    if (script_ieq(name, u"isnull"))  return ret_bool(!args.empty() && args[0].vt == VT_NULL);
    if (script_ieq(name, u"isobject")) return ret_bool(!args.empty() && (args[0].vt == VT_DISPATCH || args[0].vt == VT_UNKNOWN));
    if (script_ieq(name, u"isarray"))  return ret_bool(!args.empty() && (args[0].vt & VT_ARRAY) != 0);
    if (script_ieq(name, u"isdate"))   return ret_bool(!args.empty() && args[0].vt == VT_DATE);
    if (script_ieq(name, u"isnumeric")) {
        if (args.empty()) return ret_bool(false);
        VARTYPE vt = args[0].vt;
        if (vt == VT_EMPTY || vt == VT_BOOL || script_is_numeric_vt(vt)) return ret_bool(vt != VT_DATE);
        if (vt == VT_BSTR) { double d = 0.0; return ret_bool(script_to_number(args[0], &d, true) && std::isfinite(d)); }
        return ret_bool(false);
    }
    if (script_ieq(name, u"vartype")) {
        if (args.empty()) return ret_i2(0);
        return ret_i2((SHORT)(args[0].vt & (VT_TYPEMASK | VT_ARRAY)));
    }
    if (script_ieq(name, u"typename")) {
        if (args.empty()) return ret_bstr(u"Empty");
        const VARIANT &v = args[0];
        if (v.vt & VT_ARRAY) {
            switch (v.vt & VT_TYPEMASK) {
            case VT_I2: return ret_bstr(u"Integer()");
            case VT_I4: return ret_bstr(u"Long()");
            case VT_BSTR: return ret_bstr(u"String()");
            case VT_UI1: return ret_bstr(u"Byte()");
            default: return ret_bstr(u"Variant()");
            }
        }
        switch (v.vt) {
        case VT_EMPTY: return ret_bstr(u"Empty");
        case VT_NULL:  return ret_bstr(u"Null");
        case VT_I2:    return ret_bstr(u"Integer");
        case VT_I4:    return ret_bstr(u"Long");
        case VT_R4:    return ret_bstr(u"Single");
        case VT_R8:    return ret_bstr(u"Double");
        case VT_CY:    return ret_bstr(u"Currency");
        case VT_DATE:  return ret_bstr(u"Date");
        case VT_BSTR:  return ret_bstr(u"String");
        case VT_BOOL:  return ret_bstr(u"Boolean");
        case VT_UI1:   return ret_bstr(u"Byte");
        case VT_ERROR: return ret_bstr(u"Error");
        case VT_DISPATCH: {
            if (!v.pdispVal) return ret_bstr(u"Nothing");
            void *raw = nullptr;
            if (SUCCEEDED(v.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                auto *sd = static_cast<ScriptDispatchObj *>(raw);
                std::u16string cn = sd->custom_type_name();
                sd->Release();
                if (!cn.empty()) return ret_bstr(cn);
            }
            return ret_bstr(u"Object");
        }
        default: return ret_bstr(u"Unknown");
        }
    }

    /* Conversions */
    if (script_ieq(name, u"cstr") && args.size() == 1) {
        auto vct = lookup_fn<HRESULT (WINAPI *)(VARIANT *, const VARIANT *, USHORT, VARTYPE)>("oleaut32", "VariantChangeType");
        if (out && vct && SUCCEEDED(vct(out, &args[0], 0, VT_BSTR))) return true;
        return ret_bstr(a_str(0));
    }
    if (script_ieq(name, u"cbool") && args.size() == 1) return ret_bool(script_to_bool(args[0], true));
    if (script_ieq(name, u"cbyte") && args.size() == 1) {
        double d = rint(a_num(0));
        if (!(d >= 0.0 && d <= 255.0)) return vbs_err(6, u"Overflow");
        if (out) { out->vt = VT_UI1; out->bVal = (BYTE)d; }
        return true;
    }
    if (script_ieq(name, u"cint") && args.size() == 1) {
        double d = rint(a_num(0));
        if (!(d >= -32768.0 && d <= 32767.0)) return vbs_err(6, u"Overflow");
        return ret_i2((SHORT)d);
    }
    if (script_ieq(name, u"clng") && args.size() == 1) {
        double d = rint(a_num(0));
        if (!(d >= (double)INT32_MIN && d <= (double)INT32_MAX)) return vbs_err(6, u"Overflow");
        return ret_i4((LONG)d);
    }
    if (script_ieq(name, u"csng") && args.size() == 1) {
        if (out) { out->vt = VT_R4; out->fltVal = (float)a_num(0); }
        return true;
    }
    if (script_ieq(name, u"cdbl") && args.size() == 1) return ret_r8(a_num(0));
    if (script_ieq(name, u"ccur") && args.size() == 1) {
        double d = a_num(0);
        if (!std::isfinite(d) || fabs(d) > 922337203685477.0) return vbs_err(6, u"Overflow");
        if (out) { out->vt = VT_CY; out->cyVal.int64 = llround(d * 10000.0); }
        return true;
    }
    if (script_ieq(name, u"cdate") && args.size() == 1) {
        auto vct = lookup_fn<HRESULT (WINAPI *)(VARIANT *, const VARIANT *, USHORT, VARTYPE)>("oleaut32", "VariantChangeType");
        if (out && vct && SUCCEEDED(vct(out, &args[0], 0, VT_DATE))) return true;
        return ret_date(a_num(0));
    }

    /* String functions */
    if (script_ieq(name, u"len")) {
        if (args.empty()) return ret_i4(0);
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        return ret_i4((LONG)a_str(0).size());
    }
    if (script_ieq(name, u"left") && args.size() >= 2) {
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        std::u16string s = a_str(0);
        LONG n = script_double_to_long(a_num(1));
        if (n < 0) return vbs_err(5, u"Invalid procedure call or argument");
        return ret_bstr(s.substr(0, (size_t)std::min<size_t>((size_t)n, s.size())));
    }
    if (script_ieq(name, u"right") && args.size() >= 2) {
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        std::u16string s = a_str(0);
        LONG n = script_double_to_long(a_num(1));
        if (n < 0) return vbs_err(5, u"Invalid procedure call or argument");
        size_t take = std::min<size_t>((size_t)n, s.size());
        return ret_bstr(s.substr(s.size() - take, take));
    }
    if (script_ieq(name, u"mid") && args.size() >= 2) {
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        std::u16string s = a_str(0);
        LONG start = script_double_to_long(a_num(1));
        if (start < 1) return vbs_err(5, u"Invalid procedure call or argument");
        size_t pos = (size_t)(start - 1);
        if (pos >= s.size()) return ret_bstr(u"");
        if (args.size() >= 3 && args[2].vt != VT_ERROR) {
            LONG len = script_double_to_long(a_num(2));
            if (len < 0) return vbs_err(5, u"Invalid procedure call or argument");
            return ret_bstr(s.substr(pos, (size_t)len));
        }
        return ret_bstr(s.substr(pos));
    }
    if (script_ieq(name, u"lcase") && args.size() == 1) {
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        std::u16string s = a_str(0);
        for (char16_t &c : s) if (c >= 'A' && c <= 'Z') c = (char16_t)(c + 32);
        return ret_bstr(s);
    }
    if (script_ieq(name, u"ucase") && args.size() == 1) {
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        std::u16string s = a_str(0);
        for (char16_t &c : s) if (c >= 'a' && c <= 'z') c = (char16_t)(c - 32);
        return ret_bstr(s);
    }
    if (script_ieq(name, u"trim") || script_ieq(name, u"ltrim") || script_ieq(name, u"rtrim")) {
        if (args.empty()) return ret_bstr(u"");
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        std::u16string s = a_str(0);
        size_t a = 0, b = s.size();
        if (!script_ieq(name, u"rtrim")) while (a < b && s[a] == ' ') a++;
        if (!script_ieq(name, u"ltrim")) while (b > a && s[b - 1] == ' ') b--;
        return ret_bstr(s.substr(a, b - a));
    }
    if (script_ieq(name, u"instr")) {
        /* InStr([start,] string1, string2[, compare]) */
        if (args.size() < 2) return vbs_err(450, u"Wrong number of arguments");
        LONG start = 1;
        size_t s1i = 0, s2i = 1, cmpi = 2;
        bool has_start = (args.size() >= 3 && (args.size() == 4 || script_is_numeric_vt(args[0].vt) || args[0].vt == VT_EMPTY || args[0].vt == VT_NULL || args[0].vt == VT_BOOL));
        if (has_start) {
            if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
            start = script_double_to_long(a_num(0, 1.0));
            s1i = 1; s2i = 2; cmpi = 3;
        }
        if (start < 1) return vbs_err(5, u"Invalid procedure call or argument");
        if (args[s1i].vt == VT_NULL || args[s2i].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        std::u16string s1 = a_str(s1i), s2 = a_str(s2i);
        LONG cmp = (cmpi < args.size() && args[cmpi].vt != VT_ERROR) ? script_double_to_long(a_num(cmpi, 0.0)) : 0;
        if (cmp != 0 && cmp != 1) return vbs_err(5, u"Invalid procedure call or argument");
        if (s1.empty() || (size_t)(start - 1) >= s1.size()) return ret_i4(0);
        if (s2.empty()) return ret_i4(start);
        if (cmp == 1) {
            s1 = script_ascii_lower(s1);
            s2 = script_ascii_lower(s2);
        }
        size_t f = s1.find(s2, (size_t)(start - 1));
        return ret_i4(f == std::u16string::npos ? 0 : (LONG)(f + 1));
    }
    if (script_ieq(name, u"instrrev")) {
        /* InStrRev(stringcheck, stringmatch[, start[, compare]]) */
        if (args.size() < 2) return vbs_err(450, u"Wrong number of arguments");
        if (args[0].vt == VT_NULL || args[1].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        std::u16string s1 = a_str(0), s2 = a_str(1);
        LONG start = (args.size() >= 3 && args[2].vt != VT_ERROR) ? script_double_to_long(a_num(2, -1.0)) : -1;
        LONG cmp = (args.size() >= 4 && args[3].vt != VT_ERROR) ? script_double_to_long(a_num(3, 0.0)) : 0;
        if ((start == 0 || start < -1) || (cmp != 0 && cmp != 1)) return vbs_err(5, u"Invalid procedure call or argument");
        if (s1.empty()) return ret_i4(0);
        size_t max_pos = (start == -1) ? s1.size() : (size_t)start;
        if (max_pos > s1.size()) return ret_i4(0);
        if (s2.empty()) return ret_i4((LONG)max_pos);
        if (s2.size() > max_pos) return ret_i4(0);
        if (cmp == 1) { s1 = script_ascii_lower(s1); s2 = script_ascii_lower(s2); }
        size_t f = s1.rfind(s2, max_pos - s2.size());
        return ret_i4(f == std::u16string::npos ? 0 : (LONG)(f + 1));
    }
    if (script_ieq(name, u"replace") && args.size() >= 3) {
        std::u16string s = a_str(0), find_s = a_str(1), rep_s = a_str(2);
        LONG start = (args.size() >= 4 && args[3].vt != VT_ERROR) ? script_double_to_long(a_num(3, 1.0)) : 1;
        LONG count = (args.size() >= 5 && args[4].vt != VT_ERROR) ? script_double_to_long(a_num(4, -1.0)) : -1;
        LONG cmp = (args.size() >= 6 && args[5].vt != VT_ERROR) ? script_double_to_long(a_num(5, 0.0)) : 0;
        if (start < 1) return vbs_err(5, u"Invalid procedure call or argument");
        if ((size_t)(start - 1) >= s.size()) return ret_bstr(u"");
        std::u16string sub = s.substr((size_t)(start - 1));
        if (find_s.empty() || count == 0) return ret_bstr(sub);
        std::u16string hay = cmp == 1 ? script_ascii_lower(sub) : sub;
        std::u16string ndl = cmp == 1 ? script_ascii_lower(find_s) : find_s;
        std::u16string res;
        size_t pos = 0; LONG done = 0;
        while (pos < sub.size() && (count < 0 || done < count)) {
            size_t f = hay.find(ndl, pos);
            if (f == std::u16string::npos) break;
            res.append(sub.substr(pos, f - pos));
            res.append(rep_s);
            pos = f + ndl.size();
            done++;
        }
        res.append(sub.substr(pos));
        return ret_bstr(res);
    }
    if (script_ieq(name, u"strcomp") && args.size() >= 2) {
        if (args[0].vt == VT_NULL || args[1].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        std::u16string a = a_str(0), b = a_str(1);
        LONG cmp = (args.size() >= 3 && args[2].vt != VT_ERROR) ? script_double_to_long(a_num(2, 0.0)) : 0;
        if (cmp == 1) { a = script_ascii_lower(a); b = script_ascii_lower(b); }
        return ret_i2(a < b ? -1 : a > b ? 1 : 0);
    }
    if (script_ieq(name, u"space") && args.size() == 1) {
        LONG n = script_double_to_long(a_num(0));
        if (n < 0) return vbs_err(5, u"Invalid procedure call or argument");
        return ret_bstr(std::u16string((size_t)std::min<LONG>(n, 65536), u' '));
    }
    if (script_ieq(name, u"string") && args.size() == 2) {
        LONG n = script_double_to_long(a_num(0));
        if (n < 0) return vbs_err(5, u"Invalid procedure call or argument");
        char16_t ch = 0;
        if (args[1].vt == VT_BSTR) { std::u16string cs = a_str(1); if (!cs.empty()) ch = cs[0]; }
        else ch = (char16_t)((uint32_t)script_double_to_long(a_num(1)) & 0xFFu);
        return ret_bstr(std::u16string((size_t)std::min<LONG>(n, 65536), ch));
    }
    if (script_ieq(name, u"strreverse") && args.size() == 1) {
        std::u16string s = a_str(0);
        std::reverse(s.begin(), s.end());
        return ret_bstr(s);
    }
    if (script_ieq(name, u"asc") || script_ieq(name, u"ascw")) {
        std::u16string s = a_str(0);
        if (s.empty()) return vbs_err(5, u"Invalid procedure call or argument");
        return ret_i2((SHORT)(uint16_t)s[0]);
    }
    if (script_ieq(name, u"chr") || script_ieq(name, u"chrw")) {
        LONG c = script_double_to_long(a_num(0));
        char16_t ch = (char16_t)(c & 0xFFFF);
        if (out) { out->vt = VT_BSTR; out->bstrVal = tt_SysAllocStringLen(reinterpret_cast<const WCHAR *>(&ch), 1); }
        return true;
    }

    /* Date / Time functions */
    if (script_ieq(name, u"dateserial") && args.size() == 3) {
        int y = (int)script_double_to_long(a_num(0)), m = (int)script_double_to_long(a_num(1)), d = (int)script_double_to_long(a_num(2));
        if (y >= 0 && y < 30) y += 2000;
        else if (y >= 30 && y < 100) y += 1900;
        /* Normalize month/day via days arithmetic */
        int adj_m = m - 1;
        int y_add = (adj_m >= 0) ? (adj_m / 12) : ((adj_m - 11) / 12);
        y += y_add;
        m = (adj_m - y_add * 12) + 1;
        int64_t days = ole_ymd_to_days(y, m, 1) + (int64_t)(d - 1);
        return ret_date((double)days);
    }
    if (script_ieq(name, u"timeserial") && args.size() == 3) {
        int64_t secs = (int64_t)script_double_to_long(a_num(0)) * 3600 +
                       (int64_t)script_double_to_long(a_num(1)) * 60 +
                       (int64_t)script_double_to_long(a_num(2));
        return ret_date((double)secs / 86400.0);
    }
    if (script_ieq(name, u"year") || script_ieq(name, u"month") || script_ieq(name, u"day") ||
        script_ieq(name, u"hour") || script_ieq(name, u"minute") || script_ieq(name, u"second") ||
        script_ieq(name, u"weekday")) {
        if (args.empty()) return vbs_err(450, u"Wrong number of arguments");
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        double dt = 0.0;
        if (args[0].vt == VT_DATE) dt = args[0].date;
        else {
            auto vct = lookup_fn<HRESULT (WINAPI *)(VARIANT *, const VARIANT *, USHORT, VARTYPE)>("oleaut32", "VariantChangeType");
            VARIANT dv; tt_VariantInit(&dv);
            if (vct && SUCCEEDED(vct(&dv, &args[0], 0, VT_DATE))) dt = dv.date;
            else dt = a_num(0);
            tt_VariantClear(&dv);
        }
        int y, m, d, hh, mm, ss, dow;
        if (!ole_date_unpack(dt, &y, &m, &d, &hh, &mm, &ss, &dow))
            return vbs_err(6, u"Overflow");
        if (script_ieq(name, u"year")) return ret_i2((SHORT)y);
        if (script_ieq(name, u"month")) return ret_i2((SHORT)m);
        if (script_ieq(name, u"day")) return ret_i2((SHORT)d);
        if (script_ieq(name, u"hour")) return ret_i2((SHORT)hh);
        if (script_ieq(name, u"minute")) return ret_i2((SHORT)mm);
        if (script_ieq(name, u"second")) return ret_i2((SHORT)ss);
        int fdow = (args.size() >= 2 && args[1].vt != VT_ERROR) ? (int)script_double_to_long(a_num(1, 1.0)) : 1;
        if (fdow == 0) fdow = 1;
        if (fdow < 1 || fdow > 7) return vbs_err(5, u"Invalid procedure call or argument");
        return ret_i2((SHORT)(((dow - fdow + 7) % 7) + 1));
    }
    if (script_ieq(name, u"datediff") && args.size() >= 3) {
        if (args[0].vt == VT_NULL || args[1].vt == VT_NULL || args[2].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        std::u16string iv = script_ascii_lower(a_str(0));
        auto get_dt = [&](size_t idx) -> double {
            if (args[idx].vt == VT_DATE) return args[idx].date;
            auto vct = lookup_fn<HRESULT (WINAPI *)(VARIANT *, const VARIANT *, USHORT, VARTYPE)>("oleaut32", "VariantChangeType");
            VARIANT dv; tt_VariantInit(&dv);
            double r = 0.0;
            if (vct && SUCCEEDED(vct(&dv, &args[idx], 0, VT_DATE))) r = dv.date;
            else r = a_num(idx);
            tt_VariantClear(&dv);
            return r;
        };
        double d1 = get_dt(1), d2 = get_dt(2);
        int y1, m1, day1, h1, min1, s1, dow1, y2, m2, day2, h2, min2, s2, dow2;
        if (!ole_date_unpack(d1, &y1, &m1, &day1, &h1, &min1, &s1, &dow1) ||
            !ole_date_unpack(d2, &y2, &m2, &day2, &h2, &min2, &s2, &dow2))
            return vbs_err(6, u"Overflow");
        double ld1 = ole_date_to_linear_days(d1), ld2 = ole_date_to_linear_days(d2);
        int64_t res = 0;
        if (iv == u"yyyy") res = y2 - y1;
        else if (iv == u"q") res = (y2 * 4 + (m2 - 1) / 3) - (y1 * 4 + (m1 - 1) / 3);
        else if (iv == u"m") res = (y2 * 12 + m2) - (y1 * 12 + m1);
        else if (iv == u"y" || iv == u"d") res = (int64_t)std::trunc(d2) - (int64_t)std::trunc(d1);
        else if (iv == u"w") res = (int64_t)std::trunc((ld2 - ld1) / 7.0);
        else if (iv == u"ww") {
            int fdow = (args.size() >= 4 && args[3].vt != VT_ERROR) ? (int)script_double_to_long(a_num(3, 1.0)) : 1;
            if (fdow == 0) fdow = 1;
            int64_t w1 = ((int64_t)std::trunc(d1) - ((dow1 - fdow + 7) % 7)) / 7;
            int64_t w2 = ((int64_t)std::trunc(d2) - ((dow2 - fdow + 7) % 7)) / 7;
            res = w2 - w1;
        }
        else if (iv == u"h") res = (int64_t)std::trunc(ld2 * 24.0) - (int64_t)std::trunc(ld1 * 24.0);
        else if (iv == u"n") res = (int64_t)std::trunc(ld2 * 1440.0) - (int64_t)std::trunc(ld1 * 1440.0);
        else if (iv == u"s") res = llround((ld2 - ld1) * 86400.0);
        else return vbs_err(5, u"Invalid procedure call or argument");
        if (res >= INT32_MIN && res <= INT32_MAX) return ret_i4((LONG)res);
        return ret_r8((double)res);
    }
    if (script_ieq(name, u"now") || script_ieq(name, u"date") || script_ieq(name, u"time")) {
        time_t now = time(nullptr);
        struct tm tm_v;
        localtime_r(&now, &tm_v);
        if (script_ieq(name, u"date")) return ret_date((double)ole_ymd_to_days(tm_v.tm_year + 1900, tm_v.tm_mon + 1, tm_v.tm_mday));
        if (script_ieq(name, u"time")) return ret_date((double)(tm_v.tm_hour * 3600 + tm_v.tm_min * 60 + tm_v.tm_sec) / 86400.0);
        return ret_date(ole_date_pack(tm_v.tm_year + 1900, tm_v.tm_mon + 1, tm_v.tm_mday, tm_v.tm_hour, tm_v.tm_min, tm_v.tm_sec));
    }

    /* Math functions */
    if (script_ieq(name, u"abs") && args.size() == 1) {
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        double d = fabs(a_num(0));
        if (args[0].vt == VT_I2 && d <= 32767.0) return ret_i2((SHORT)d);
        if (args[0].vt == VT_I4 && d <= (double)INT32_MAX) return ret_i4((LONG)d);
        return ret_r8(d);
    }
    if (script_ieq(name, u"int") && args.size() == 1) {
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        double d = floor(a_num(0));
        if (args[0].vt == VT_I2) return ret_i2((SHORT)d);
        if (args[0].vt == VT_I4) return ret_i4((LONG)d);
        return ret_r8(d);
    }
    if (script_ieq(name, u"fix") && args.size() == 1) {
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        double d = std::trunc(a_num(0));
        if (args[0].vt == VT_I2) return ret_i2((SHORT)d);
        if (args[0].vt == VT_I4) return ret_i4((LONG)d);
        return ret_r8(d);
    }
    if (script_ieq(name, u"sgn") && args.size() == 1) {
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        double d = a_num(0);
        return ret_i2(d > 0.0 ? 1 : d < 0.0 ? -1 : 0);
    }
    if (script_ieq(name, u"sqr") && args.size() == 1) return ret_r8(sqrt(a_num(0)));
    if (script_ieq(name, u"sin") && args.size() == 1) return ret_r8(sin(a_num(0)));
    if (script_ieq(name, u"cos") && args.size() == 1) return ret_r8(cos(a_num(0)));
    if (script_ieq(name, u"tan") && args.size() == 1) return ret_r8(tan(a_num(0)));
    if (script_ieq(name, u"atn") && args.size() == 1) return ret_r8(atan(a_num(0)));
    if (script_ieq(name, u"exp") && args.size() == 1) return ret_r8(exp(a_num(0)));
    if (script_ieq(name, u"log") && args.size() == 1) return ret_r8(log(a_num(0)));
    if (script_ieq(name, u"round") && args.size() >= 1) {
        double v = a_num(0);
        int dec = args.size() >= 2 ? (int)script_double_to_long(a_num(1, 0.0)) : 0;
        double f = pow(10.0, (double)dec);
        return ret_r8(rint(v * f) / f);
    }
    if (script_ieq(name, u"hex") && args.size() == 1) {
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        char buf[32];
        double d = rint(a_num(0));
        if (!(d >= (double)INT32_MIN && d <= (double)INT32_MAX)) return vbs_err(6, u"Overflow");
        if (args[0].vt == VT_I2 || (d >= -32768.0 && d <= 32767.0 && args[0].vt != VT_I4))
            snprintf(buf, sizeof buf, "%X", (unsigned)(uint16_t)(SHORT)d);
        else
            snprintf(buf, sizeof buf, "%X", (unsigned)(uint32_t)(LONG)d);
        return ret_bstr(ascii_to_u16(buf));
    }
    if (script_ieq(name, u"oct") && args.size() == 1) {
        if (args[0].vt == VT_NULL) { if (out) out->vt = VT_NULL; return true; }
        char buf[32];
        double d = rint(a_num(0));
        if (!(d >= (double)INT32_MIN && d <= (double)INT32_MAX)) return vbs_err(6, u"Overflow");
        if (args[0].vt == VT_I2 || (d >= -32768.0 && d <= 32767.0 && args[0].vt != VT_I4))
            snprintf(buf, sizeof buf, "%o", (unsigned)(uint16_t)(SHORT)d);
        else
            snprintf(buf, sizeof buf, "%o", (unsigned)(uint32_t)(LONG)d);
        return ret_bstr(ascii_to_u16(buf));
    }
    if (script_ieq(name, u"rgb") && args.size() == 3) {
        LONG r = std::max<LONG>(0, std::min<LONG>(255, script_double_to_long(a_num(0))));
        LONG g = std::max<LONG>(0, std::min<LONG>(255, script_double_to_long(a_num(1))));
        LONG b = std::max<LONG>(0, std::min<LONG>(255, script_double_to_long(a_num(2))));
        return ret_i4(r | (g << 8) | (b << 16));
    }

    /* Array / Split / Join / UBound / LBound */
    if (script_ieq(name, u"array")) {
        auto sacv = lookup_fn<SAFEARRAY *(WINAPI *)(VARTYPE, LONG, ULONG)>("oleaut32", "SafeArrayCreateVector");
        auto sape = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, LONG *, void *)>("oleaut32", "SafeArrayPutElement");
        if (out && sacv && sape) {
            SAFEARRAY *sa = sacv(VT_VARIANT, 0, (ULONG)args.size());
            if (sa) {
                for (size_t i = 0; i < args.size(); i++) {
                    LONG idx = (LONG)i;
                    VARIANT c; tt_VariantInit(&c); tt_VariantCopy(&c, &args[i]);
                    sape(sa, &idx, &c);
                    tt_VariantClear(&c);
                }
                out->vt = VT_ARRAY | VT_VARIANT;
                out->parray = sa;
            }
        }
        return true;
    }
    if (script_ieq(name, u"split") && args.size() >= 1) {
        auto sacv = lookup_fn<SAFEARRAY *(WINAPI *)(VARTYPE, LONG, ULONG)>("oleaut32", "SafeArrayCreateVector");
        auto sape = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, LONG *, void *)>("oleaut32", "SafeArrayPutElement");
        std::u16string s = a_str(0);
        std::u16string sep = (args.size() >= 2 && args[1].vt != VT_ERROR) ? a_str(1) : u" ";
        LONG count = (args.size() >= 3 && args[2].vt != VT_ERROR) ? script_double_to_long(a_num(2, -1.0)) : -1;
        LONG cmp = (args.size() >= 4 && args[3].vt != VT_ERROR) ? script_double_to_long(a_num(3, 0.0)) : 0;
        std::vector<std::u16string> parts;
        if (!s.empty() && count != 0) {
            if (sep.empty()) parts.push_back(s);
            else {
                std::u16string hay = cmp == 1 ? script_ascii_lower(s) : s;
                std::u16string ndl = cmp == 1 ? script_ascii_lower(sep) : sep;
                size_t pos = 0;
                while (true) {
                    if (count > 0 && (LONG)parts.size() + 1 >= count) { parts.push_back(s.substr(pos)); break; }
                    size_t f = hay.find(ndl, pos);
                    if (f == std::u16string::npos) { parts.push_back(s.substr(pos)); break; }
                    parts.push_back(s.substr(pos, f - pos));
                    pos = f + ndl.size();
                }
            }
        }
        if (out && sacv && sape) {
            SAFEARRAY *sa = sacv(VT_VARIANT, 0, (ULONG)parts.size());
            if (sa) {
                for (size_t i = 0; i < parts.size(); i++) {
                    LONG idx = (LONG)i;
                    VARIANT sv; tt_VariantInit(&sv); sv.vt = VT_BSTR; sv.bstrVal = alloc_bstr(parts[i]);
                    sape(sa, &idx, &sv);
                    tt_VariantClear(&sv);
                }
                out->vt = VT_ARRAY | VT_VARIANT; out->parray = sa;
            }
        }
        return true;
    }
    if (script_ieq(name, u"join") && args.size() >= 1) {
        std::u16string sep = (args.size() >= 2 && args[1].vt != VT_ERROR) ? a_str(1) : u" ";
        if (!(args[0].vt & VT_ARRAY) || !script_sa_is_variant(args[0].parray, 1))
            return vbs_err(13, u"Type mismatch");
        auto saglb = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *)>("oleaut32", "SafeArrayGetLBound");
        auto sagub = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *)>("oleaut32", "SafeArrayGetUBound");
        auto sage = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, LONG *, void *)>("oleaut32", "SafeArrayGetElement");
        LONG lb = 0, ub = -1;
        std::u16string res;
        if (saglb && sagub && sage && SUCCEEDED(saglb(args[0].parray, 1, &lb)) && SUCCEEDED(sagub(args[0].parray, 1, &ub))) {
            size_t cnt = 0;
            for (int64_t i = lb; i <= ub && cnt < 10000; i++, cnt++) {
                if (i > lb) res.append(sep);
                LONG idx = (LONG)i;
                VARIANT v; tt_VariantInit(&v);
                if (SUCCEEDED(sage(args[0].parray, &idx, &v))) res.append(script_to_string(v, true));
                tt_VariantClear(&v);
            }
        }
        return ret_bstr(res);
    }
    if ((script_ieq(name, u"ubound") || script_ieq(name, u"lbound")) && args.size() >= 1) {
        if (!(args[0].vt & VT_ARRAY) || !args[0].parray || !tt_mem_readable(args[0].parray, sizeof(SAFEARRAY)))
            return vbs_err(13, u"Type mismatch");
        LONG dim_l = args.size() >= 2 ? script_double_to_long(a_num(1, 1.0)) : 1;
        auto sagd = lookup_fn<UINT (WINAPI *)(SAFEARRAY *)>("oleaut32", "SafeArrayGetDim");
        if (!sagd || dim_l < 1 || (UINT)dim_l > sagd(args[0].parray)) return vbs_err(9, u"Subscript out of range");
        UINT dim = (UINT)dim_l;
        auto fn_b = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *)>(
            "oleaut32", script_ieq(name, u"ubound") ? "SafeArrayGetUBound" : "SafeArrayGetLBound");
        LONG bnd = 0;
        if (!fn_b || FAILED(fn_b(args[0].parray, dim, &bnd))) return vbs_err(9, u"Subscript out of range");
        return ret_i4(bnd);
    }
    if (script_ieq(name, u"eval") && args.size() == 1) {
        std::u16string expr = a_str(0);
        if (!expr.empty() && (expr[0] == 0xFEFF || expr[0] == 0xFFFE)) expr.erase(expr.begin());
        *hr_out = script_eval_expr(scope, st, expr, out, depth + 1);
        return true;
    }
    if ((script_ieq(name, u"execute") || script_ieq(name, u"executeglobal")) && args.size() == 1) {
        std::u16string code = a_str(0);
        if (!code.empty() && (code[0] == 0xFEFF || code[0] == 0xFFFE)) code.erase(code.begin());
        if (!code.empty() && (code[0] == 0xFEFF || code[0] == 0xFFFE)) return vbs_err(1032, u"Invalid character");
        ScriptDispatchObj *tgt = scope;
        ComBox<ScriptDispatchObj> gs;
        if (script_ieq(name, u"executeglobal") && st) {
            pthread_mutex_lock(&st->mu);
            gs = st->global_scope.lock();
            pthread_mutex_unlock(&st->mu);
            if (gs) tgt = gs->ptr;
        }
        *hr_out = script_eval_block(tgt, st, code, false, nullptr, depth + 1);
        return true;
    }
    if (script_ieq(name, u"getref") && args.size() == 1) {
        std::u16string fn_name = script_trim(a_str(0));
        if (fn_name.empty()) { *hr_out = E_INVALIDARG; return true; }
        if (scope && out) {
            VARIANT existing; tt_VariantInit(&existing);
            bool found = scope->get_member(fn_name, &existing);
            if (!found && st) {
                ComBox<ScriptDispatchObj> gs;
                pthread_mutex_lock(&st->mu);
                gs = st->global_scope.lock();
                pthread_mutex_unlock(&st->mu);
                if (gs && gs->ptr != scope) found = gs->ptr->get_member(fn_name, &existing);
            }
            if (found && existing.vt == VT_DISPATCH && existing.pdispVal) { *out = existing; return true; }
            tt_VariantClear(&existing);
        }
        if (out) {
            auto *ref = new (std::nothrow) ScriptDispatchObj(st, u"Function");
            if (!ref) { *hr_out = E_OUTOFMEMORY; return true; }
            ref->set_proc(fn_name + u"()", {}, false);
            out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(ref);
        }
        return true;
    }
    if (script_ieq(name, u"createobject") && args.size() >= 1) {
        std::u16string progid = a_str(0);
        auto clsid_from = lookup_fn<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromProgID");
        auto co_create = lookup_fn<HRESULT (WINAPI *)(const GUID *, IUnknown *, DWORD, const GUID *, void **)>("ole32", "CoCreateInstance");
        GUID clsid = {};
        IDispatch *disp = nullptr;
        if (clsid_from && co_create &&
            SUCCEEDED(clsid_from(reinterpret_cast<const WCHAR *>(progid.c_str()), &clsid)) &&
            SUCCEEDED(co_create(&clsid, nullptr, 0x17, &IID_IDispatch_, (void **)&disp)) && disp) {
            if (out) { out->vt = VT_DISPATCH; out->pdispVal = disp; }
            else disp->Release();
            return true;
        }
        return vbs_err(429, u"ActiveX component can't create object");
    }
    return false;
}

/* Helper to advance index past quotes/parens/brackets/braces while scanning top-level operators */
static inline bool script_scan_step(const std::u16string &t, size_t &i, int &par, int &brk, int &brc, char16_t &q, bool vbs)
{
    char16_t c = t[i];
    if (q) {
        if (vbs) {
            if (c == '"') {
                if (i + 1 < t.size() && t[i + 1] == '"') { i++; return true; }
                q = 0;
            }
        } else {
            if (c == '\\' && i + 1 < t.size()) { i++; return true; }
            if (c == q) q = 0;
        }
        return true;
    }
    if (c == '"' || (!vbs && c == '\'')) { q = c; return true; }
    if (c == '(') { par++; return true; }
    if (c == ')' && par > 0) { par--; return true; }
    if (!vbs && c == '[') { brk++; return true; }
    if (!vbs && c == ']' && brk > 0) { brk--; return true; }
    if (!vbs && c == '{') { brc++; return true; }
    if (!vbs && c == '}' && brc > 0) { brc--; return true; }
    return (par != 0 || brk != 0 || brc != 0);
}

static bool script_is_kw_at(const std::u16string &t, size_t i, const char16_t *kw, size_t kw_len, bool ci)
{
    if (i + kw_len > t.size()) return false;
    if (i > 0 && script_is_ident_char(t[i - 1])) return false;
    if (i + kw_len < t.size() && script_is_ident_char(t[i + kw_len])) return false;
    if (ci) return script_ieq(t.substr(i, kw_len), std::u16string(kw, kw_len));
    return t.compare(i, kw_len, kw, kw_len) == 0;
}

static bool script_is_unary_ctx(const std::u16string &t, size_t i, bool vbs);
static bool script_is_vbs_amp_suffix(const std::u16string &t, size_t idx)
{
    if (idx < 2 || idx >= t.size() || t[idx] != '&') return false;
    auto is_hex = [](char16_t c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); };
    auto is_oct = [](char16_t c) { return c >= '0' && c <= '7'; };
    size_t j = idx;
    while (j > 0 && is_hex(t[j - 1])) j--;
    if (j < idx && j >= 2 && (t[j - 1] == 'h' || t[j - 1] == 'H') && t[j - 2] == '&')
        return script_is_unary_ctx(t, j - 2, true);
    size_t k = idx;
    while (k > 0 && is_oct(t[k - 1])) k--;
    if (k < idx) {
        if (k >= 2 && (t[k - 1] == 'o' || t[k - 1] == 'O') && t[k - 2] == '&')
            return script_is_unary_ctx(t, k - 2, true);
        if (k >= 1 && t[k - 1] == '&')
            return script_is_unary_ctx(t, k - 1, true);
    }
    return false;
}

static bool script_is_unary_ctx(const std::u16string &t, size_t i, bool vbs)
{
    size_t p = i;
    while (p > 0 && (t[p - 1] == ' ' || t[p - 1] == '\t')) p--;
    if (p == 0) return true;
    char16_t prev = t[p - 1];
    if (prev == '(' || prev == '[' || prev == '{' || prev == ',' || prev == '=' || prev == '!' ||
        prev == '<' || prev == '>' || (prev == '&' && !(vbs && script_is_vbs_amp_suffix(t, p - 1))) ||
        prev == '|' || prev == '^' || prev == '+' ||
        prev == '-' || prev == '*' || prev == '/' || prev == '%' || prev == '?' || prev == ':' ||
        prev == '~' || prev == '\\')
        return true;
    if (script_is_ident_char(prev)) {
        size_t s = p;
        while (s > 0 && script_is_ident_char(t[s - 1])) s--;
        std::u16string w = t.substr(s, p - s);
        if (vbs) {
            if (script_ieq(w, u"and") || script_ieq(w, u"or") || script_ieq(w, u"xor") ||
                script_ieq(w, u"not") || script_ieq(w, u"eqv") || script_ieq(w, u"imp") ||
                script_ieq(w, u"mod") || script_ieq(w, u"is") || script_ieq(w, u"new"))
                return true;
        } else {
            if (w == u"return" || w == u"typeof" || w == u"void" || w == u"delete" ||
                w == u"in" || w == u"instanceof" || w == u"new" || w == u"throw")
                return true;
        }
    }
    return false;
}

static HRESULT script_get_prop_val(const VARIANT &base, const std::u16string &prop,
                                   const std::shared_ptr<ScriptRuntimeState> &st, bool vbs, VARIANT *out)
{
    tt_VariantInit(out);
    if (base.vt == VT_BSTR) {
        if (!vbs && prop == u"length") {
            std::u16string s; if (base.bstrVal) safe_read_wstr(base.bstrVal, &s, true);
            out->vt = VT_I4; out->lVal = (LONG)s.size();
            return S_OK;
        }
        if (!vbs && st) {
            ComBox<ScriptDispatchObj> sp;
            pthread_mutex_lock(&st->mu); sp = st->str_proto; pthread_mutex_unlock(&st->mu);
            if (sp && sp->ptr->get_member(prop, out)) return S_OK;
        }
        return S_OK;
    }
    if (!vbs && script_is_numeric_vt(base.vt) && st) {
        ComBox<ScriptDispatchObj> np;
        pthread_mutex_lock(&st->mu); np = st->num_proto; pthread_mutex_unlock(&st->mu);
        if (np && np->ptr->get_member(prop, out)) return S_OK;
        return S_OK;
    }
    if (!vbs && base.vt == VT_BOOL && st) {
        ComBox<ScriptDispatchObj> bp;
        pthread_mutex_lock(&st->mu); bp = st->bool_proto; pthread_mutex_unlock(&st->mu);
        if (bp && bp->ptr->get_member(prop, out)) return S_OK;
        return S_OK;
    }
    if (base.vt == VT_DISPATCH && base.pdispVal && probe_com_vtable(base.pdispVal, 7)) {
        /* Live VBScript Err properties */
        if (vbs && st) {
            void *raw = nullptr;
            if (SUCCEEDED(base.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                auto *sd = static_cast<ScriptDispatchObj *>(raw);
                bool is_err = (sd->kind() == u"VbsErr");
                sd->Release();
                if (is_err) {
                    pthread_mutex_lock(&st->mu);
                    LONG en = st->err_number;
                    std::u16string es = st->err_source, ed = st->err_desc, eh = st->err_help;
                    DWORD ec = st->err_help_ctx;
                    pthread_mutex_unlock(&st->mu);
                    if (script_ieq(prop, u"number")) { out->vt = VT_I4; out->lVal = en; return S_OK; }
                    if (script_ieq(prop, u"source")) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(es); return S_OK; }
                    if (script_ieq(prop, u"description")) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(ed); return S_OK; }
                    if (script_ieq(prop, u"helpfile")) { out->vt = VT_BSTR; out->bstrVal = alloc_bstr(eh); return S_OK; }
                    if (script_ieq(prop, u"helpcontext")) { out->vt = VT_I4; out->lVal = (LONG)ec; return S_OK; }
                }
            }
        }
        IDispatchEx_ *dex = nullptr;
        if (SUCCEEDED(base.pdispVal->QueryInterface(IID_IDispatchEx_, (void **)&dex)) && dex && probe_com_vtable(dex, 9)) {
            BSTR pn = alloc_bstr(prop);
            DISPID pid = -1;
            DWORD grfdex = script_host_grfdex(st, vbs ? 0x8u : 0x1u);
            if (pn && SUCCEEDED(dex->GetDispID(pn, grfdex, &pid))) {
                DISPPARAMS dp = {};
                EXCEPINFO ei = {};
                WORD gf = vbs ? (DISPATCH_PROPERTYGET_ | DISPATCH_METHOD_) : DISPATCH_PROPERTYGET_;
                auto *sp = new (std::nothrow) ScriptCallerSP(st, g_script_has_caller, g_script_ext_caller);
                dex->InvokeEx(pid, 0, gf, &dp, out, &ei, sp);
                if (sp) sp->Release();
                if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
                if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
                if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
            }
            if (pn) tt_SysFreeString(pn);
            dex->Release();
            return S_OK;
        }
        if (dex && probe_com_ptr(dex)) dex->Release();
        WCHAR *pn = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(prop.c_str()));
        DISPID pid = -1;
        if (SUCCEEDED(base.pdispVal->GetIDsOfNames(IID_NULL_, &pn, 1, 0, &pid))) {
            DISPPARAMS dp = {};
            WORD gf = vbs ? (DISPATCH_PROPERTYGET_ | DISPATCH_METHOD_) : DISPATCH_PROPERTYGET_;
            base.pdispVal->Invoke(pid, IID_NULL_, 0, gf, &dp, out, nullptr, nullptr);
        }
    }
    return S_OK;
}

static HRESULT script_set_prop_val(const VARIANT &base, const std::u16string &prop, const VARIANT &val,
                                   const std::shared_ptr<ScriptRuntimeState> &st, bool vbs)
{
    if (base.vt != VT_DISPATCH || !base.pdispVal || !probe_com_vtable(base.pdispVal, 7)) return S_OK;
    void *raw = nullptr;
    if (SUCCEEDED(base.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
        auto *sd = static_cast<ScriptDispatchObj *>(raw);
        if (vbs && st && sd->kind() == u"VbsErr") {
            pthread_mutex_lock(&st->mu);
            if (script_ieq(prop, u"number")) { double d = 0.0; script_to_number(val, &d, true); st->err_number = script_double_to_long(d); }
            else if (script_ieq(prop, u"source")) st->err_source = script_to_string(val, true);
            else if (script_ieq(prop, u"description")) st->err_desc = script_to_string(val, true);
            else if (script_ieq(prop, u"helpfile")) st->err_help = script_to_string(val, true);
            else if (script_ieq(prop, u"helpcontext")) { double d = 0.0; script_to_number(val, &d, true); st->err_help_ctx = (DWORD)script_double_to_long(d); }
            pthread_mutex_unlock(&st->mu);
            sd->Release();
            return S_OK;
        }
        sd->set_member(prop, val, false);
        if (sd->kind() == u"Array") {
            /* Update Array.length if prop is a non-negative integer index >= length */
            bool is_idx = !prop.empty();
            uint64_t idx = 0;
            for (char16_t c : prop) {
                if (c < '0' || c > '9') { is_idx = false; break; }
                idx = idx * 10u + (uint64_t)(c - '0');
                if (idx >= 0x7FFFFFFFu) { is_idx = false; break; }
            }
            if (is_idx && (size_t)(idx + 1u) > script_arr_len(sd)) script_arr_set_len(sd, (size_t)(idx + 1u));
        }
        sd->Release();
        return S_OK;
    }
    IDispatchEx_ *dex = nullptr;
    DISPID putid = -3 /* DISPID_PROPERTYPUT */;
    VARIANT vcopy; tt_VariantInit(&vcopy); tt_VariantCopy(&vcopy, &val);
    DISPPARAMS dp = {};
    dp.rgvarg = &vcopy; dp.cArgs = 1; dp.rgdispidNamedArgs = &putid; dp.cNamedArgs = 1;
    HRESULT hr = S_OK;
    if (SUCCEEDED(base.pdispVal->QueryInterface(IID_IDispatchEx_, (void **)&dex)) && dex && probe_com_vtable(dex, 9)) {
        BSTR pn = alloc_bstr(prop);
        DISPID pid = -1;
        DWORD grfdex = script_host_grfdex(st, (vbs ? 0x8u : 0x1u) | 2u /* fdexNameEnsure */);
        if (pn && SUCCEEDED(dex->GetDispID(pn, grfdex, &pid))) {
            auto *sp = new (std::nothrow) ScriptCallerSP(st, g_script_has_caller, g_script_ext_caller);
            hr = dex->InvokeEx(pid, 0, DISPATCH_PROPERTYPUT_, &dp, nullptr, nullptr, sp);
            if (sp) sp->Release();
        }
        if (pn) tt_SysFreeString(pn);
        dex->Release();
    } else {
        if (dex && probe_com_ptr(dex)) dex->Release();
        WCHAR *pn = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(prop.c_str()));
        DISPID pid = -1;
        if (SUCCEEDED(base.pdispVal->GetIDsOfNames(IID_NULL_, &pn, 1, 0, &pid)))
            hr = base.pdispVal->Invoke(pid, IID_NULL_, 0, DISPATCH_PROPERTYPUT_, &dp, nullptr, nullptr, nullptr);
    }
    tt_VariantClear(&vcopy);
    return hr;
}

static HRESULT script_eval_expr_impl(ScriptDispatchObj *scope, const std::shared_ptr<ScriptRuntimeState> &st,
                                     const std::u16string &raw, VARIANT *out, bool want_res, int depth)
{
    tt_VariantInit(out);
    if (depth > 48) return S_OK;
    std::u16string t = script_trim(raw);
    if (t.empty()) return S_OK;
    bool vbs = st && st->is_vbscript;

    /* Strip balanced outer parens */
    while (t.size() >= 2 && t.front() == '(' && t.back() == ')') {
        int d = 0; char16_t q = 0; bool wraps = true;
        for (size_t i = 0; i < t.size(); i++) {
            char16_t c = t[i];
            if (q) {
                if (vbs) { if (c == '"') { if (i + 1 < t.size() && t[i + 1] == '"') { i++; continue; } q = 0; } }
                else { if (c == '\\' && i + 1 < t.size()) { i++; continue; } if (c == q) q = 0; }
                continue;
            }
            if (c == '"' || (!vbs && c == '\'')) { q = c; continue; }
            if (c == '(') d++;
            else if (c == ')') { d--; if (d == 0 && i + 1 < t.size()) { wraps = false; break; } }
        }
        if (!wraps) break;
        t = script_trim(t.substr(1, t.size() - 2));
    }
    if (t.empty()) return S_OK;

    /* 0. Comma expression in JS */
    if (!vbs) {
        std::vector<std::u16string> parts;
        script_split_top(t, ',', parts, false);
        if (parts.size() > 1) {
            HRESULT hr = S_OK;
            for (size_t i = 0; i < parts.size(); i++) {
                tt_VariantClear(out);
                hr = script_eval_expr(scope, st, parts[i], out, depth + 1);
                if (FAILED(hr)) return hr;
            }
            return hr;
        }
    }

    /* Helper to assign a value to an lvalue expression (ident, base.prop, base[key]) */
    auto assign_lval = [&](const std::u16string &lhs_raw, const VARIANT &val) -> HRESULT {
        std::u16string lhs = script_trim(lhs_raw);
        /* Check trailing [key] */
        if (!vbs && !lhs.empty() && lhs.back() == ']') {
            int brk = 0; char16_t q = 0; size_t lb = std::u16string::npos;
            for (size_t i = lhs.size(); i > 0; i--) {
                char16_t c = lhs[i - 1];
                if (q) { if (c == q) q = 0; continue; }
                if (c == '"' || c == '\'') { q = c; continue; }
                if (c == ']') brk++;
                else if (c == '[') { if (--brk == 0) { lb = i - 1; break; } }
            }
            if (lb != std::u16string::npos && lb > 0) {
                VARIANT base, kv; tt_VariantInit(&base); tt_VariantInit(&kv);
                script_eval_expr(scope, st, lhs.substr(0, lb), &base, depth + 1);
                script_eval_expr(scope, st, lhs.substr(lb + 1, lhs.size() - lb - 2), &kv, depth + 1);
                HRESULT hr = script_set_prop_val(base, script_to_string(kv, false), val, st, false);
                tt_VariantClear(&base); tt_VariantClear(&kv);
                return hr;
            }
        }
        /* Check top-level rightmost '.' */
        size_t dot = std::u16string::npos;
        {
            int par = 0, brk = 0, brc = 0; char16_t q = 0;
            for (size_t i = 0; i < lhs.size(); i++) {
                if (script_scan_step(lhs, i, par, brk, brc, q, vbs)) continue;
                if (lhs[i] == '.') dot = i;
            }
        }
        if (dot != std::u16string::npos && dot > 0 && dot + 1 < lhs.size()) {
            VARIANT base; tt_VariantInit(&base);
            script_eval_expr(scope, st, lhs.substr(0, dot), &base, depth + 1);
            HRESULT hr = script_set_prop_val(base, script_trim(lhs.substr(dot + 1)), val, st, vbs);
            tt_VariantClear(&base);
            return hr;
        }
        if (scope && !lhs.empty()) {
            bool is_fn = false, is_nat = false;
            std::vector<std::u16string> fparams;
            script_extract_fn_meta(val, &is_fn, &is_nat, &fparams);
            ScriptDispatchObj *dst = scope;
            ComBox<ScriptDispatchObj> gs;
            if (!vbs && scope->kind() == u"CallFrame" && !scope->has_own_member(lhs) && st) {
                pthread_mutex_lock(&st->mu); gs = st->global_scope.lock(); pthread_mutex_unlock(&st->mu);
                if (gs) dst = gs->ptr;
            }
            bool decl = (dst != scope);
            dst->set_member(lhs, val, decl && !is_nat, is_fn && !is_nat, false, std::move(fparams));
        }
        return S_OK;
    };

    /* 1. JS assignment expressions (=, +=, -=, *=, /=, %=, &=, |=, ^=, <<=, >>=, >>>=) */
    if (!vbs) {
        int par = 0, brk = 0, brc = 0; char16_t q = 0;
        for (size_t i = 0; i < t.size(); i++) {
            if (script_scan_step(t, i, par, brk, brc, q, false)) continue;
            if (t[i] == '=' && (i + 1 >= t.size() || t[i + 1] != '=')) {
                size_t op_s = i;
                std::u16string aop = u"=";
                if (i >= 3 && t.compare(i - 3, 3, u">>>") == 0) { op_s = i - 3; aop = u">>>="; }
                else if (i >= 2 && (t.compare(i - 2, 2, u"<<") == 0 || t.compare(i - 2, 2, u">>") == 0)) { op_s = i - 2; aop = t.substr(i - 2, 3); }
                else if (i >= 1 && (t[i - 1] == '=' || t[i - 1] == '!' || t[i - 1] == '<' || t[i - 1] == '>')) { continue; }
                else if (i >= 1 && (t[i - 1] == '+' || t[i - 1] == '-' || t[i - 1] == '*' || t[i - 1] == '/' ||
                                    t[i - 1] == '%' || t[i - 1] == '&' || t[i - 1] == '|' || t[i - 1] == '^')) {
                    op_s = i - 1; aop = t.substr(i - 1, 2);
                }
                std::u16string lhs = script_trim(t.substr(0, op_s));
                std::u16string rhs = script_trim(t.substr(i + 1));
                if (lhs.empty()) continue;
                if (aop == u"=") {
                    HRESULT hr = script_eval_expr(scope, st, rhs, out, depth + 1);
                    if (FAILED(hr)) return hr;
                    return assign_lval(lhs, *out);
                }
                VARIANT lv, rv; tt_VariantInit(&lv); tt_VariantInit(&rv);
                script_eval_expr(scope, st, lhs, &lv, depth + 1);
                HRESULT hr = script_eval_expr(scope, st, rhs, &rv, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&lv); tt_VariantClear(&rv); return hr; }
                if (aop == u"+=" && (lv.vt == VT_BSTR || rv.vt == VT_BSTR)) {
                    out->vt = VT_BSTR;
                    out->bstrVal = alloc_bstr(script_to_string(lv, false) + script_to_string(rv, false));
                } else {
                    double dl = 0.0, dr = 0.0;
                    script_to_number(lv, &dl, false);
                    script_to_number(rv, &dr, false);
                    if (aop == u"+=") script_set_number(out, dl + dr);
                    else if (aop == u"-=") script_set_number(out, dl - dr);
                    else if (aop == u"*=") script_set_number(out, dl * dr);
                    else if (aop == u"/=") script_set_number(out, dl / dr);
                    else if (aop == u"%=") script_set_number(out, fmod(dl, dr));
                    else if (aop == u"&=") { out->vt = VT_I4; out->lVal = script_to_int32(dl) & script_to_int32(dr); }
                    else if (aop == u"|=") { out->vt = VT_I4; out->lVal = script_to_int32(dl) | script_to_int32(dr); }
                    else if (aop == u"^=") { out->vt = VT_I4; out->lVal = script_to_int32(dl) ^ script_to_int32(dr); }
                    else if (aop == u"<<=") { out->vt = VT_I4; out->lVal = (LONG)((uint32_t)script_to_int32(dl) << (script_to_uint32(dr) & 31u)); }
                    else if (aop == u">>=") { out->vt = VT_I4; out->lVal = script_to_int32(dl) >> (script_to_uint32(dr) & 31u); }
                    else if (aop == u">>>=") script_set_number(out, (double)(script_to_uint32(dl) >> (script_to_uint32(dr) & 31u)));
                }
                tt_VariantClear(&lv); tt_VariantClear(&rv);
                return assign_lval(lhs, *out);
            }
        }
    }

    /* 2. JS ternary cond ? a : b */
    if (!vbs) {
        int par = 0, brk = 0, brc = 0; char16_t q = 0;
        size_t qpos = std::u16string::npos, cpos = std::u16string::npos;
        int tdepth = 0;
        for (size_t i = 0; i < t.size(); i++) {
            if (script_scan_step(t, i, par, brk, brc, q, false)) continue;
            if (t[i] == '?') {
                if (qpos == std::u16string::npos) qpos = i;
                else tdepth++;
            } else if (t[i] == ':' && qpos != std::u16string::npos) {
                if (tdepth == 0) { cpos = i; break; }
                tdepth--;
            }
        }
        if (qpos != std::u16string::npos && cpos != std::u16string::npos) {
            VARIANT cv; tt_VariantInit(&cv);
            HRESULT hr = script_eval_expr(scope, st, t.substr(0, qpos), &cv, depth + 1);
            if (FAILED(hr)) { tt_VariantClear(&cv); return hr; }
            bool cond = script_to_bool(cv, false);
            tt_VariantClear(&cv);
            return script_eval_expr(scope, st, cond ? t.substr(qpos + 1, cpos - qpos - 1) : t.substr(cpos + 1), out, depth + 1);
        }
    }

    /* 3. Logical operators */
    if (!vbs) {
        /* JS || (lowest), then && */
        for (int pass = 0; pass < 2; pass++) {
            char16_t ch = (pass == 0) ? '|' : '&';
            int par = 0, brk = 0, brc = 0; char16_t q = 0;
            size_t pos = std::u16string::npos;
            for (size_t i = 0; i + 1 < t.size(); i++) {
                if (script_scan_step(t, i, par, brk, brc, q, false)) continue;
                if (t[i] == ch && t[i + 1] == ch) { pos = i; i++; }
            }
            if (pos != std::u16string::npos) {
                VARIANT lv; tt_VariantInit(&lv);
                HRESULT hr = script_eval_expr(scope, st, t.substr(0, pos), &lv, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&lv); return hr; }
                bool lb = script_to_bool(lv, false);
                if ((pass == 0 && lb) || (pass == 1 && !lb)) { *out = lv; return S_OK; }
                tt_VariantClear(&lv);
                return script_eval_expr(scope, st, t.substr(pos + 2), out, depth + 1);
            }
        }
    } else {
        /* VBS: Imp, Eqv, Xor, Or, And (left-to-right; bitwise on numbers, logical on bools, VT_NULL aware) */
        static const struct { const char16_t *kw; size_t len; } kVbsLog[] = {
            { u"imp", 3 }, { u"eqv", 3 }, { u"xor", 3 }, { u"or", 2 }, { u"and", 3 }
        };
        for (int oi = 0; oi < 5; oi++) {
            int par = 0, brk = 0, brc = 0; char16_t q = 0;
            size_t pos = std::u16string::npos;
            for (size_t i = 0; i < t.size(); i++) {
                if (script_scan_step(t, i, par, brk, brc, q, true)) continue;
                if (script_is_kw_at(t, i, kVbsLog[oi].kw, kVbsLog[oi].len, true)) pos = i;
            }
            if (pos != std::u16string::npos) {
                VARIANT lv, rv; tt_VariantInit(&lv); tt_VariantInit(&rv);
                HRESULT hr = script_eval_expr(scope, st, t.substr(0, pos), &lv, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&lv); return hr; }
                hr = script_eval_expr(scope, st, t.substr(pos + kVbsLog[oi].len), &rv, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&lv); tt_VariantClear(&rv); return hr; }
                if (oi == 4 /* And */) {
                    if ((lv.vt == VT_BOOL && !lv.boolVal) || (rv.vt == VT_BOOL && !rv.boolVal)) {
                        out->vt = VT_BOOL; out->boolVal = VARIANT_FALSE;
                    } else if (lv.vt == VT_NULL || rv.vt == VT_NULL) {
                        out->vt = VT_NULL;
                    } else if (lv.vt == VT_BOOL && rv.vt == VT_BOOL) {
                        out->vt = VT_BOOL; out->boolVal = (lv.boolVal && rv.boolVal) ? VARIANT_TRUE : VARIANT_FALSE;
                    } else {
                        double dl = 0.0, dr = 0.0; script_to_number(lv, &dl, true); script_to_number(rv, &dr, true);
                        script_set_number(out, (double)(script_to_int32(dl) & script_to_int32(dr)), true);
                    }
                } else if (oi == 3 /* Or */) {
                    if ((lv.vt == VT_BOOL && lv.boolVal) || (rv.vt == VT_BOOL && rv.boolVal)) {
                        out->vt = VT_BOOL; out->boolVal = VARIANT_TRUE;
                    } else if (lv.vt == VT_NULL || rv.vt == VT_NULL) {
                        out->vt = VT_NULL;
                    } else if (lv.vt == VT_BOOL && rv.vt == VT_BOOL) {
                        out->vt = VT_BOOL; out->boolVal = (lv.boolVal || rv.boolVal) ? VARIANT_TRUE : VARIANT_FALSE;
                    } else {
                        double dl = 0.0, dr = 0.0; script_to_number(lv, &dl, true); script_to_number(rv, &dr, true);
                        script_set_number(out, (double)(script_to_int32(dl) | script_to_int32(dr)), true);
                    }
                } else {
                    if (lv.vt == VT_NULL || rv.vt == VT_NULL) {
                        if (oi == 0 && lv.vt == VT_BOOL && !lv.boolVal) { out->vt = VT_BOOL; out->boolVal = VARIANT_TRUE; }
                        else if (oi == 0 && rv.vt == VT_BOOL && rv.boolVal) { out->vt = VT_BOOL; out->boolVal = VARIANT_TRUE; }
                        else out->vt = VT_NULL;
                    } else if (lv.vt == VT_BOOL && rv.vt == VT_BOOL) {
                        bool a = lv.boolVal != 0, b = rv.boolVal != 0;
                        bool r = (oi == 2) ? (a != b) : (oi == 1) ? (a == b) : (!a || b);
                        out->vt = VT_BOOL; out->boolVal = r ? VARIANT_TRUE : VARIANT_FALSE;
                    } else {
                        double dl = 0.0, dr = 0.0; script_to_number(lv, &dl, true); script_to_number(rv, &dr, true);
                        int32_t a = script_to_int32(dl), b = script_to_int32(dr);
                        int32_t r = (oi == 2) ? (a ^ b) : (oi == 1) ? ~(a ^ b) : (~a | b);
                        script_set_number(out, (double)r, true);
                    }
                }
                tt_VariantClear(&lv); tt_VariantClear(&rv);
                return S_OK;
            }
        }
        /* VBS unary Not (lower precedence than comparisons!) */
        if (t.size() > 3 && script_ieq(t.substr(0, 3), u"not") && !script_is_ident_char(t[3])) {
            VARIANT v; tt_VariantInit(&v);
            HRESULT hr = script_eval_expr(scope, st, t.substr(3), &v, depth + 1);
            if (FAILED(hr)) { tt_VariantClear(&v); return hr; }
            if (v.vt == VT_NULL) out->vt = VT_NULL;
            else if (v.vt == VT_BOOL) { out->vt = VT_BOOL; out->boolVal = v.boolVal ? VARIANT_FALSE : VARIANT_TRUE; }
            else { double d = 0.0; script_to_number(v, &d, true); script_set_number(out, (double)(~script_to_int32(d)), true); }
            tt_VariantClear(&v);
            return S_OK;
        }
    }

    /* 4. JS bitwise |, ^, & */
    if (!vbs) {
        const char16_t bops[3] = { '|', '^', '&' };
        for (int bi = 0; bi < 3; bi++) {
            char16_t op = bops[bi];
            int par = 0, brk = 0, brc = 0; char16_t q = 0;
            size_t pos = std::u16string::npos;
            for (size_t i = 0; i < t.size(); i++) {
                if (script_scan_step(t, i, par, brk, brc, q, false)) continue;
                if (t[i] == op && (i + 1 >= t.size() || t[i + 1] != op) && (i == 0 || t[i - 1] != op) &&
                    (i + 1 >= t.size() || t[i + 1] != '='))
                    pos = i;
            }
            if (pos != std::u16string::npos) {
                VARIANT lv, rv; tt_VariantInit(&lv); tt_VariantInit(&rv);
                script_eval_expr(scope, st, t.substr(0, pos), &lv, depth + 1);
                script_eval_expr(scope, st, t.substr(pos + 1), &rv, depth + 1);
                double dl = 0.0, dr = 0.0; script_to_number(lv, &dl, false); script_to_number(rv, &dr, false);
                int32_t a = script_to_int32(dl), b = script_to_int32(dr);
                out->vt = VT_I4;
                out->lVal = (op == '|') ? (a | b) : (op == '^') ? (a ^ b) : (a & b);
                tt_VariantClear(&lv); tt_VariantClear(&rv);
                return S_OK;
            }
        }
    }

    /* 5. Comparisons (JS: ===, !==, ==, != then <=, >=, <, >, instanceof, in; VBS: =, <>, <=, >=, <, >, Is) */
    if (!vbs) {
        /* 5a. Equality */
        {
            int par = 0, brk = 0, brc = 0; char16_t q = 0;
            size_t pos = std::u16string::npos, oplen = 0;
            int kind = 0; /* 1:== 2:!= 3:=== 4:!== */
            for (size_t i = 0; i + 1 < t.size(); i++) {
                if (script_scan_step(t, i, par, brk, brc, q, false)) continue;
                if (t[i] == '=' && t[i + 1] == '=') {
                    if (i + 2 < t.size() && t[i + 2] == '=') { pos = i; oplen = 3; kind = 3; i += 2; }
                    else { pos = i; oplen = 2; kind = 1; i += 1; }
                } else if (t[i] == '!' && t[i + 1] == '=') {
                    if (i + 2 < t.size() && t[i + 2] == '=') { pos = i; oplen = 3; kind = 4; i += 2; }
                    else { pos = i; oplen = 2; kind = 2; i += 1; }
                }
            }
            if (pos != std::u16string::npos) {
                VARIANT lv, rv; tt_VariantInit(&lv); tt_VariantInit(&rv);
                HRESULT hr = script_eval_expr(scope, st, t.substr(0, pos), &lv, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&lv); return hr; }
                hr = script_eval_expr(scope, st, t.substr(pos + oplen), &rv, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&lv); tt_VariantClear(&rv); return hr; }
                bool res = (kind == 3) ? script_strict_eq(lv, rv) :
                           (kind == 4) ? !script_strict_eq(lv, rv) :
                           (kind == 1) ? script_abstract_eq(lv, rv, false) : !script_abstract_eq(lv, rv, false);
                tt_VariantClear(&lv); tt_VariantClear(&rv);
                out->vt = VT_BOOL; out->boolVal = res ? VARIANT_TRUE : VARIANT_FALSE;
                return S_OK;
            }
        }
        /* 5b. Relational: <=, >=, <, >, instanceof, in */
        {
            int par = 0, brk = 0, brc = 0; char16_t q = 0;
            size_t pos = std::u16string::npos, oplen = 0;
            int kind = 0; /* 1:< 2:> 3:<= 4:>= 5:instanceof 6:in */
            for (size_t i = 0; i < t.size(); i++) {
                if (script_scan_step(t, i, par, brk, brc, q, false)) continue;
                if (t[i] == '<') {
                    if (i + 1 < t.size() && t[i + 1] == '<') { i++; continue; }
                    if (i + 1 < t.size() && t[i + 1] == '=') { pos = i; oplen = 2; kind = 3; i++; }
                    else { pos = i; oplen = 1; kind = 1; }
                } else if (t[i] == '>') {
                    if (i + 1 < t.size() && t[i + 1] == '>') { i++; if (i + 1 < t.size() && t[i + 1] == '>') i++; continue; }
                    if (i + 1 < t.size() && t[i + 1] == '=') { pos = i; oplen = 2; kind = 4; i++; }
                    else { pos = i; oplen = 1; kind = 2; }
                } else if (script_is_kw_at(t, i, u"instanceof", 10, false)) {
                    pos = i; oplen = 10; kind = 5; i += 9;
                } else if (script_is_kw_at(t, i, u"in", 2, false)) {
                    pos = i; oplen = 2; kind = 6; i += 1;
                }
            }
            if (pos != std::u16string::npos) {
                VARIANT lv, rv; tt_VariantInit(&lv); tt_VariantInit(&rv);
                script_eval_expr(scope, st, t.substr(0, pos), &lv, depth + 1);
                script_eval_expr(scope, st, t.substr(pos + oplen), &rv, depth + 1);
                bool res = false;
                if (kind >= 1 && kind <= 4) {
                    int cmp = 0;
                    if (script_compare_rel(lv, rv, false, &cmp)) {
                        res = (kind == 1) ? (cmp < 0) : (kind == 2) ? (cmp > 0) : (kind == 3) ? (cmp <= 0) : (cmp >= 0);
                    }
                } else if (kind == 5 /* instanceof */) {
                    if (lv.vt == VT_DISPATCH && lv.pdispVal && rv.vt == VT_DISPATCH && rv.pdispVal) {
                        VARIANT pv; tt_VariantInit(&pv);
                        script_get_prop_val(rv, u"prototype", st, false, &pv);
                        if (pv.vt == VT_DISPATCH && pv.pdispVal) {
                            void *rl = nullptr, *rp = nullptr;
                            if (SUCCEEDED(lv.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &rl)) && rl &&
                                SUCCEEDED(pv.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &rp)) && rp) {
                                res = static_cast<ScriptDispatchObj *>(rp)->is_proto_of(static_cast<ScriptDispatchObj *>(rl));
                            }
                            if (rl) static_cast<ScriptDispatchObj *>(rl)->Release();
                            if (rp) static_cast<ScriptDispatchObj *>(rp)->Release();
                        }
                        tt_VariantClear(&pv);
                    }
                } else if (kind == 6 /* in */) {
                    std::u16string k = script_to_string(lv, false);
                    if (rv.vt == VT_DISPATCH && rv.pdispVal) {
                        void *raw = nullptr;
                        if (SUCCEEDED(rv.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                            VARIANT tmp; tt_VariantInit(&tmp);
                            res = static_cast<ScriptDispatchObj *>(raw)->get_member(k, &tmp);
                            tt_VariantClear(&tmp);
                            static_cast<ScriptDispatchObj *>(raw)->Release();
                        } else {
                            WCHAR *wn = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(k.c_str()));
                            DISPID did = -1;
                            res = SUCCEEDED(rv.pdispVal->GetIDsOfNames(IID_NULL_, &wn, 1, 0, &did));
                        }
                    }
                }
                tt_VariantClear(&lv); tt_VariantClear(&rv);
                out->vt = VT_BOOL; out->boolVal = res ? VARIANT_TRUE : VARIANT_FALSE;
                return S_OK;
            }
        }
    } else {
        /* VBS comparisons: =, <>, <=, >=, <, >, Is */
        int par = 0, brk = 0, brc = 0; char16_t q = 0;
        size_t pos = std::u16string::npos, oplen = 0;
        int kind = 0; /* 1:= 2:<> 3:< 4:> 5:<= 6:>= 7:Is */
        for (size_t i = 0; i < t.size(); i++) {
            if (script_scan_step(t, i, par, brk, brc, q, true)) continue;
            if (t[i] == '<') {
                if (i + 1 < t.size() && t[i + 1] == '>') { pos = i; oplen = 2; kind = 2; i++; }
                else if (i + 1 < t.size() && t[i + 1] == '=') { pos = i; oplen = 2; kind = 5; i++; }
                else { pos = i; oplen = 1; kind = 3; }
            } else if (t[i] == '>') {
                if (i + 1 < t.size() && t[i + 1] == '=') { pos = i; oplen = 2; kind = 6; i++; }
                else { pos = i; oplen = 1; kind = 4; }
            } else if (t[i] == '=') {
                pos = i; oplen = 1; kind = 1;
            } else if (script_is_kw_at(t, i, u"is", 2, true)) {
                pos = i; oplen = 2; kind = 7; i++;
            }
        }
        if (pos != std::u16string::npos) {
            VARIANT lv, rv; tt_VariantInit(&lv); tt_VariantInit(&rv);
            HRESULT hr = script_eval_expr(scope, st, t.substr(0, pos), &lv, depth + 1);
            if (FAILED(hr)) { tt_VariantClear(&lv); return hr; }
            hr = script_eval_expr(scope, st, t.substr(pos + oplen), &rv, depth + 1);
            if (FAILED(hr)) { tt_VariantClear(&lv); tt_VariantClear(&rv); return hr; }
            if (kind == 7 /* Is */) {
                bool eq = ((lv.vt == VT_DISPATCH || lv.vt == VT_NULL) && (rv.vt == VT_DISPATCH || rv.vt == VT_NULL)) &&
                          ((lv.vt == VT_DISPATCH ? lv.pdispVal : nullptr) == (rv.vt == VT_DISPATCH ? rv.pdispVal : nullptr));
                out->vt = VT_BOOL; out->boolVal = eq ? VARIANT_TRUE : VARIANT_FALSE;
            } else if (lv.vt == VT_NULL || rv.vt == VT_NULL) {
                out->vt = VT_NULL;
            } else if (kind == 1 || kind == 2) {
                bool eq = script_abstract_eq(lv, rv, true);
                out->vt = VT_BOOL; out->boolVal = (kind == 1 ? eq : !eq) ? VARIANT_TRUE : VARIANT_FALSE;
            } else {
                int cmp = 0; bool res = false;
                if (script_compare_rel(lv, rv, true, &cmp)) {
                    res = (kind == 3) ? (cmp < 0) : (kind == 4) ? (cmp > 0) : (kind == 5) ? (cmp <= 0) : (cmp >= 0);
                }
                out->vt = VT_BOOL; out->boolVal = res ? VARIANT_TRUE : VARIANT_FALSE;
            }
            tt_VariantClear(&lv); tt_VariantClear(&rv);
            return S_OK;
        }
    }

    /* 6. JS bit shifts <<, >>, >>> */
    if (!vbs) {
        int par = 0, brk = 0, brc = 0; char16_t q = 0;
        size_t pos = std::u16string::npos, oplen = 0;
        int kind = 0;
        for (size_t i = 0; i + 1 < t.size(); i++) {
            if (script_scan_step(t, i, par, brk, brc, q, false)) continue;
            if (t[i] == '<' && t[i + 1] == '<') { pos = i; oplen = 2; kind = 1; i++; }
            else if (t[i] == '>' && t[i + 1] == '>') {
                if (i + 2 < t.size() && t[i + 2] == '>') { pos = i; oplen = 3; kind = 3; i += 2; }
                else { pos = i; oplen = 2; kind = 2; i++; }
            }
        }
        if (pos != std::u16string::npos) {
            VARIANT lv, rv; tt_VariantInit(&lv); tt_VariantInit(&rv);
            script_eval_expr(scope, st, t.substr(0, pos), &lv, depth + 1);
            script_eval_expr(scope, st, t.substr(pos + oplen), &rv, depth + 1);
            double dl = 0.0, dr = 0.0; script_to_number(lv, &dl, false); script_to_number(rv, &dr, false);
            uint32_t sh = script_to_uint32(dr) & 31u;
            if (kind == 1) { out->vt = VT_I4; out->lVal = (LONG)((uint32_t)script_to_int32(dl) << sh); }
            else if (kind == 2) { out->vt = VT_I4; out->lVal = script_to_int32(dl) >> sh; }
            else script_set_number(out, (double)(script_to_uint32(dl) >> sh));
            tt_VariantClear(&lv); tt_VariantClear(&rv);
            return S_OK;
        }
    }

    /* 7. VBS string concat & (lower than + / -) */
    if (vbs) {
        int par = 0, brk = 0, brc = 0; char16_t q = 0;
        size_t pos = std::u16string::npos;
        for (size_t i = 0; i < t.size(); i++) {
            if (script_scan_step(t, i, par, brk, brc, q, true)) continue;
            if (t[i] == '&' && i > 0 && !script_is_unary_ctx(t, i, true) && !script_is_vbs_amp_suffix(t, i))
                pos = i;
        }
        if (pos != std::u16string::npos) {
            VARIANT lv, rv; tt_VariantInit(&lv); tt_VariantInit(&rv);
            script_eval_expr(scope, st, t.substr(0, pos), &lv, depth + 1);
            script_eval_expr(scope, st, t.substr(pos + 1), &rv, depth + 1);
            out->vt = VT_BSTR;
            out->bstrVal = alloc_bstr(script_to_string(lv, true) + script_to_string(rv, true));
            tt_VariantClear(&lv); tt_VariantClear(&rv);
            return S_OK;
        }
    }

    /* 8. Additive (+, -) skipping scientific exponents (1e-5) and unary prefix +/- */
    {
        int par = 0, brk = 0, brc = 0; char16_t q = 0;
        size_t pos = std::u16string::npos;
        char16_t op = 0;
        for (size_t i = 0; i < t.size(); i++) {
            if (script_scan_step(t, i, par, brk, brc, q, vbs)) continue;
            char16_t c = t[i];
            if ((c == '+' || c == '-') && i > 0) {
                /* Skip ++ / -- */
                if (!vbs && ((i + 1 < t.size() && t[i + 1] == c) || t[i - 1] == c)) continue;
                /* Skip scientific exponent 1e-5 / 1E+5 */
                if (i >= 2 && (t[i - 1] == 'e' || t[i - 1] == 'E') && (t[i - 2] >= '0' && t[i - 2] <= '9')) continue;
                if (script_is_unary_ctx(t, i, vbs)) continue;
                pos = i; op = c;
            }
        }
        if (pos != std::u16string::npos) {
            VARIANT lv, rv; tt_VariantInit(&lv); tt_VariantInit(&rv);
            HRESULT hr = script_eval_expr(scope, st, t.substr(0, pos), &lv, depth + 1);
            if (FAILED(hr)) { tt_VariantClear(&lv); return hr; }
            hr = script_eval_expr(scope, st, t.substr(pos + 1), &rv, depth + 1);
            if (FAILED(hr)) { tt_VariantClear(&lv); tt_VariantClear(&rv); return hr; }
            if (vbs && (lv.vt == VT_NULL || rv.vt == VT_NULL)) {
                out->vt = VT_NULL;
            } else if (op == '+' && ((!vbs && (lv.vt == VT_BSTR || rv.vt == VT_BSTR)) ||
                                     (vbs && lv.vt == VT_BSTR && rv.vt == VT_BSTR))) {
                out->vt = VT_BSTR;
                out->bstrVal = alloc_bstr(script_to_string(lv, vbs) + script_to_string(rv, vbs));
            } else {
                double dl = 0.0, dr = 0.0;
                script_to_number(lv, &dl, vbs);
                script_to_number(rv, &dr, vbs);
                double r = (op == '+') ? (dl + dr) : (dl - dr);
                script_set_number(out, r, vbs && lv.vt == VT_I2 && rv.vt == VT_I2, lv.vt == VT_R8 || rv.vt == VT_R8);
            }
            tt_VariantClear(&lv); tt_VariantClear(&rv);
            return S_OK;
        }
    }

    /* 9. Multiplicative (JS: *, /, %; VBS: Mod, \, *, /) */
    {
        int par = 0, brk = 0, brc = 0; char16_t q = 0;
        size_t pos = std::u16string::npos, oplen = 1;
        int kind = 0; /* 1:* 2:/ 3:%/Mod 4:\ */
        for (size_t i = 0; i < t.size(); i++) {
            if (script_scan_step(t, i, par, brk, brc, q, vbs)) continue;
            if (vbs && script_is_kw_at(t, i, u"mod", 3, true)) { pos = i; oplen = 3; kind = 3; i += 2; }
            else if (vbs && t[i] == '\\' && kind != 3) { pos = i; oplen = 1; kind = 4; }
            else if ((t[i] == '*' || t[i] == '/' || (!vbs && t[i] == '%')) && i > 0 && (!vbs || (kind != 3 && kind != 4))) {
                pos = i; oplen = 1; kind = (t[i] == '*') ? 1 : (t[i] == '/') ? 2 : 3;
            }
        }
        if (pos != std::u16string::npos) {
            VARIANT lv, rv; tt_VariantInit(&lv); tt_VariantInit(&rv);
            script_eval_expr(scope, st, t.substr(0, pos), &lv, depth + 1);
            script_eval_expr(scope, st, t.substr(pos + oplen), &rv, depth + 1);
            if (vbs && (lv.vt == VT_NULL || rv.vt == VT_NULL)) {
                out->vt = VT_NULL;
            } else {
                double dl = 0.0, dr = 0.0;
                script_to_number(lv, &dl, vbs);
                script_to_number(rv, &dr, vbs);
                if (kind == 1) script_set_number(out, dl * dr, vbs && lv.vt == VT_I2 && rv.vt == VT_I2, lv.vt == VT_R8 || rv.vt == VT_R8);
                else if (kind == 2) script_set_number(out, dl / dr, false, vbs || lv.vt == VT_R8 || rv.vt == VT_R8);
                else if (kind == 3) {
                    if (vbs) {
                        int64_t a = (int64_t)script_to_int32(dl), b = (int64_t)script_to_int32(dr);
                        script_set_number(out, b ? (double)(a % b) : 0.0, true);
                    } else script_set_number(out, fmod(dl, dr));
                } else if (kind == 4) {
                    int64_t a = (int64_t)script_to_int32(dl), b = (int64_t)script_to_int32(dr);
                    script_set_number(out, b ? (double)(a / b) : 0.0, true);
                }
            }
            tt_VariantClear(&lv); tt_VariantClear(&rv);
            return S_OK;
        }
    }

    /* 9b. VBS exponentiation ^ */
    if (vbs) {
        int par = 0, brk = 0, brc = 0; char16_t q = 0;
        size_t pos = std::u16string::npos;
        for (size_t i = 0; i < t.size(); i++) {
            if (script_scan_step(t, i, par, brk, brc, q, true)) continue;
            if (t[i] == '^' && i > 0) pos = i;
        }
        if (pos != std::u16string::npos) {
            VARIANT lv, rv; tt_VariantInit(&lv); tt_VariantInit(&rv);
            script_eval_expr(scope, st, t.substr(0, pos), &lv, depth + 1);
            script_eval_expr(scope, st, t.substr(pos + 1), &rv, depth + 1);
            double dl = 0.0, dr = 0.0; script_to_number(lv, &dl, true); script_to_number(rv, &dr, true);
            out->vt = VT_R8; out->dblVal = pow(dl, dr);
            tt_VariantClear(&lv); tt_VariantClear(&rv);
            return S_OK;
        }
    }

    /* 10. Unary prefix operators (!, ~, +, -, typeof, void, delete, ++, --) */
    if (!vbs && t[0] == '!') {
        VARIANT v; tt_VariantInit(&v);
        HRESULT hr = script_eval_expr(scope, st, t.substr(1), &v, depth + 1);
        if (FAILED(hr)) { tt_VariantClear(&v); return hr; }
        out->vt = VT_BOOL; out->boolVal = script_to_bool(v, false) ? VARIANT_FALSE : VARIANT_TRUE;
        tt_VariantClear(&v);
        return S_OK;
    }
    if (!vbs && t[0] == '~') {
        VARIANT v; tt_VariantInit(&v);
        script_eval_expr(scope, st, t.substr(1), &v, depth + 1);
        double d = 0.0; script_to_number(v, &d, false);
        tt_VariantClear(&v);
        out->vt = VT_I4; out->lVal = ~script_to_int32(d);
        return S_OK;
    }
    if (!vbs && t.size() > 2 && ((t[0] == '+' && t[1] == '+') || (t[0] == '-' && t[1] == '-'))) {
        std::u16string lval = script_trim(t.substr(2));
        VARIANT v; tt_VariantInit(&v);
        script_eval_expr(scope, st, lval, &v, depth + 1);
        double d = 0.0; script_to_number(v, &d, false);
        tt_VariantClear(&v);
        script_set_number(out, d + (t[0] == '+' ? 1.0 : -1.0));
        assign_lval(lval, *out);
        return S_OK;
    }
    if (t.size() > 1 && (t[0] == '+' || t[0] == '-')) {
        VARIANT v; tt_VariantInit(&v);
        HRESULT hr = script_eval_expr(scope, st, t.substr(1), &v, depth + 1);
        if (FAILED(hr)) { tt_VariantClear(&v); return hr; }
        if (vbs && v.vt == VT_NULL) { out->vt = VT_NULL; tt_VariantClear(&v); return S_OK; }
        double d = 0.0; script_to_number(v, &d, vbs);
        double r = (t[0] == '-') ? -d : d;
        bool pref_i2 = vbs && v.vt == VT_I2;
        bool force_r8 = (v.vt == VT_R8) || (r == 0.0 && std::signbit(r));
        tt_VariantClear(&v);
        script_set_number(out, r, pref_i2, force_r8);
        return S_OK;
    }
    if (!vbs && t.size() > 6 && t.compare(0, 6, u"typeof") == 0 && !script_is_ident_char(t[6])) {
        VARIANT v; tt_VariantInit(&v);
        script_eval_expr(scope, st, t.substr(6), &v, depth + 1);
        out->vt = VT_BSTR; out->bstrVal = alloc_bstr(script_typeof(v));
        tt_VariantClear(&v);
        return S_OK;
    }
    if (!vbs && t.size() > 4 && t.compare(0, 4, u"void") == 0 && !script_is_ident_char(t[4])) {
        script_eval_expr(scope, st, t.substr(4), nullptr, depth + 1);
        out->vt = VT_EMPTY;
        return S_OK;
    }
    if (!vbs && t.size() > 6 && t.compare(0, 6, u"delete") == 0 && !script_is_ident_char(t[6])) {
        std::u16string target = script_trim(t.substr(6));
        bool ok = true;
        size_t dot = std::u16string::npos;
        int par = 0, brk = 0, brc = 0; char16_t q = 0;
        for (size_t i = 0; i < target.size(); i++) {
            if (script_scan_step(target, i, par, brk, brc, q, false)) continue;
            if (target[i] == '.') dot = i;
        }
        if (dot != std::u16string::npos && dot > 0 && dot + 1 < target.size()) {
            VARIANT base; tt_VariantInit(&base);
            if (SUCCEEDED(script_eval_expr(scope, st, target.substr(0, dot), &base, depth + 1)) &&
                base.vt == VT_DISPATCH && base.pdispVal) {
                std::u16string pn_s = script_trim(target.substr(dot + 1));
                IDispatchEx_ *dex = nullptr;
                if (SUCCEEDED(base.pdispVal->QueryInterface(IID_IDispatchEx_, (void **)&dex)) && dex && probe_com_vtable(dex, 9)) {
                    BSTR pn = alloc_bstr(pn_s);
                    if (pn) {
                        ok = SUCCEEDED(dex->DeleteMemberByName(pn, script_host_grfdex(st, 0x1u)));
                        tt_SysFreeString(pn);
                    }
                    dex->Release();
                } else {
                    if (dex && probe_com_ptr(dex)) dex->Release();
                    ok = false;
                }
            }
            tt_VariantClear(&base);
        } else if (scope && !target.empty()) {
            if (scope->has_own_member(target)) ok = scope->delete_member(target);
            else if (st) {
                ComBox<ScriptDispatchObj> gs;
                pthread_mutex_lock(&st->mu); gs = st->global_scope.lock(); pthread_mutex_unlock(&st->mu);
                if (gs && gs->ptr->has_own_member(target)) ok = gs->ptr->delete_member(target);
            }
        }
        out->vt = VT_BOOL; out->boolVal = ok ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }

    /* 10b. Postfix ++ / -- */
    if (!vbs && t.size() > 2 && ((t[t.size() - 2] == '+' && t.back() == '+') || (t[t.size() - 2] == '-' && t.back() == '-'))) {
        std::u16string lval = script_trim(t.substr(0, t.size() - 2));
        VARIANT oldv, newv; tt_VariantInit(&oldv); tt_VariantInit(&newv);
        script_eval_expr(scope, st, lval, &oldv, depth + 1);
        double d = 0.0; script_to_number(oldv, &d, false);
        tt_VariantClear(&oldv);
        script_set_number(out, d);
        script_set_number(&newv, d + (t.back() == '+' ? 1.0 : -1.0));
        assign_lval(lval, newv);
        tt_VariantClear(&newv);
        return S_OK;
    }

    /* 11. Primitives & literals */
    if (script_ieq(t, u"true"))  { out->vt = VT_BOOL; out->boolVal = VARIANT_TRUE; return S_OK; }
    if (script_ieq(t, u"false")) { out->vt = VT_BOOL; out->boolVal = VARIANT_FALSE; return S_OK; }
    if ((!vbs && t == u"null") || (vbs && script_ieq(t, u"null"))) { out->vt = VT_NULL; return S_OK; }
    if (vbs && script_ieq(t, u"nothing")) { out->vt = VT_DISPATCH; out->pdispVal = nullptr; return S_OK; }
    if ((!vbs && t == u"undefined") || (vbs && script_ieq(t, u"empty"))) { out->vt = VT_EMPTY; return S_OK; }
    if (!vbs && t == u"Infinity") { out->vt = VT_R8; out->dblVal = INFINITY; return S_OK; }
    if (!vbs && t == u"NaN") { out->vt = VT_R8; out->dblVal = NAN; return S_OK; }
    if (vbs && script_ieq(t, u"me") && scope) {
        scope->AddRef(); out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(scope); return S_OK;
    }

    /* String literal (handles JS \n\r\t\b\f\v\0\xNN\uNNNN and VBS "" escapes) */
    if (t.size() >= 2 && ((t.front() == '"' && t.back() == '"') || (!vbs && t.front() == '\'' && t.back() == '\''))) {
        char16_t q = t.front();
        bool single = true;
        for (size_t i = 1; i + 1 < t.size(); i++) {
            if (vbs) {
                if (t[i] == '"') {
                    if (i + 2 < t.size() && t[i + 1] == '"') { i++; continue; }
                    single = false; break;
                }
            } else {
                if (t[i] == '\\') { i++; continue; }
                if (t[i] == q) { single = false; break; }
            }
        }
        if (single) {
            std::u16string un;
            auto hv = [](char16_t c) -> int {
                if (c >= '0' && c <= '9') return (int)(c - '0');
                if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
                if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
                return -1;
            };
            for (size_t i = 1; i + 1 < t.size(); i++) {
                if (vbs) {
                    if (t[i] == '"' && i + 2 < t.size() && t[i + 1] == '"') { un.push_back('"'); i++; }
                    else un.push_back(t[i]);
                } else if (t[i] == '\\' && i + 2 < t.size()) {
                    char16_t n = t[++i];
                    if (n == 'n') un.push_back('\n');
                    else if (n == 'r') un.push_back('\r');
                    else if (n == 't') un.push_back('\t');
                    else if (n == 'b') un.push_back('\b');
                    else if (n == 'f') un.push_back('\f');
                    else if (n == 'v') un.push_back('\v');
                    else if (n == '0') un.push_back('\0');
                    else if (n == 'x' && i + 2 < t.size() - 1) {
                        int h1 = hv(t[i + 1]), h2 = hv(t[i + 2]);
                        if (h1 >= 0 && h2 >= 0) { un.push_back((char16_t)((h1 << 4) | h2)); i += 2; }
                        else un.push_back(n);
                    } else if (n == 'u' && i + 4 < t.size() - 1) {
                        int h1 = hv(t[i + 1]), h2 = hv(t[i + 2]), h3 = hv(t[i + 3]), h4 = hv(t[i + 4]);
                        if (h1 >= 0 && h2 >= 0 && h3 >= 0 && h4 >= 0) {
                            un.push_back((char16_t)((h1 << 12) | (h2 << 8) | (h3 << 4) | h4)); i += 4;
                        } else un.push_back(n);
                    } else un.push_back(n);
                } else {
                    un.push_back(t[i]);
                }
            }
            out->vt = VT_BSTR;
            out->bstrVal = alloc_bstr(un);
            return S_OK;
        }
    }

    /* Number literal */
    if (script_parse_number(t, out, vbs)) return S_OK;

    /* Anonymous function expression */
    if (!vbs && script_parse_func_expr(t, st, (scope && scope->kind() == u"CallFrame") ? scope : nullptr, out)) return S_OK;

    /* Object literal { k: v, ... } */
    if (!vbs && t.size() >= 2 && t.front() == '{' && t.back() == '}') {
        int brc = 0; char16_t q = 0; bool whole = true;
        for (size_t i = 0; i < t.size(); i++) {
            char16_t c = t[i];
            if (q) { if (c == '\\' && i + 1 < t.size()) { i++; continue; } if (c == q) q = 0; continue; }
            if (c == '"' || c == '\'') { q = c; continue; }
            if (c == '{') brc++;
            else if (c == '}') { brc--; if (brc == 0 && i + 1 < t.size()) { whole = false; break; } }
        }
        if (whole) {
            auto *obj = script_make_js_obj(st, u"Object");
            if (!obj) return E_OUTOFMEMORY;
            std::vector<std::u16string> entries;
            script_split_top(script_trim(t.substr(1, t.size() - 2)), ',', entries, false);
            for (const auto &e : entries) {
                auto te = script_trim(e);
                if (te.empty()) continue;
                size_t col = std::u16string::npos;
                { char16_t eq = 0; for (size_t i = 0; i < te.size(); i++) {
                    if (eq) { if (te[i] == '\\' && i + 1 < te.size()) { i++; continue; } if (te[i] == eq) eq = 0; continue; }
                    if (te[i] == '"' || te[i] == '\'') { eq = te[i]; continue; }
                    if (te[i] == ':') { col = i; break; }
                } }
                if (col == std::u16string::npos) continue;
                std::u16string k = script_trim(te.substr(0, col));
                if (k.size() >= 2 && (k.front() == '"' || k.front() == '\'')) k = k.substr(1, k.size() - 2);
                VARIANT val; tt_VariantInit(&val);
                script_eval_expr(scope, st, te.substr(col + 1), &val, depth + 1);
                obj->set_member(k, val, false);
                tt_VariantClear(&val);
            }
            out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(obj);
            return S_OK;
        }
    }

    /* Array literal [ e1, e2, ... ] */
    if (!vbs && t.size() >= 2 && t.front() == '[' && t.back() == ']') {
        int brk = 0; char16_t q = 0; bool whole = true;
        for (size_t i = 0; i < t.size(); i++) {
            char16_t c = t[i];
            if (q) { if (c == '\\' && i + 1 < t.size()) { i++; continue; } if (c == q) q = 0; continue; }
            if (c == '"' || c == '\'') { q = c; continue; }
            if (c == '[') brk++;
            else if (c == ']') { brk--; if (brk == 0 && i + 1 < t.size()) { whole = false; break; } }
        }
        if (whole) {
            auto *arr = script_make_js_obj(st, u"Array");
            if (!arr) return E_OUTOFMEMORY;
            std::vector<std::u16string> elems;
            auto inner = script_trim(t.substr(1, t.size() - 2));
            if (!inner.empty()) script_split_top(inner, ',', elems, false);
            for (size_t i = 0; i < elems.size(); i++) {
                VARIANT val; tt_VariantInit(&val);
                script_eval_expr(scope, st, elems[i], &val, depth + 1);
                char idxbuf[32]; snprintf(idxbuf, sizeof idxbuf, "%zu", i);
                arr->set_member(ascii_to_u16(idxbuf), val, false);
                tt_VariantClear(&val);
            }
            script_arr_set_len(arr, elems.size());
            out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(arr);
            return S_OK;
        }
    }

    /* new Ctor[(args)] */
    if (t.size() > 4 && script_ieq(t.substr(0, 3), u"new") && (t[3] == ' ' || t[3] == '\t')) {
        std::u16string rest = script_trim(t.substr(4));
        size_t lp = std::u16string::npos;
        {
            int par = 0, brk = 0, brc = 0; char16_t q = 0;
            for (size_t i = 0; i < rest.size(); i++) {
                if (rest[i] == '(' && par == 0 && brk == 0 && brc == 0 && !q) { lp = i; break; }
                script_scan_step(rest, i, par, brk, brc, q, vbs);
            }
        }
        std::u16string cexpr = script_trim(lp == std::u16string::npos ? rest : rest.substr(0, lp));
        std::vector<VARIANT> nargs;
        if (lp != std::u16string::npos && rest.back() == ')') {
            std::u16string as = script_trim(rest.substr(lp + 1, rest.size() - lp - 2));
            if (!as.empty()) {
                std::vector<std::u16string> ra;
                script_split_top(as, ',', ra, vbs);
                for (const auto &a : ra) {
                    VARIANT av; tt_VariantInit(&av);
                    script_eval_expr(scope, st, script_trim(a), &av, depth + 1);
                    nargs.push_back(av);
                }
            }
        }
        if (!vbs && cexpr == u"Array") {
            auto *a = script_make_js_obj(st, u"Array");
            if (!a) { for (auto &x : nargs) tt_VariantClear(&x); return E_OUTOFMEMORY; }
            if (nargs.size() == 1 && script_is_numeric_vt(nargs[0].vt)) {
                double len = 0.0; script_to_number(nargs[0], &len, false);
                if (!std::isfinite(len) || len < 0.0 || len != floor(len) || len > 4294967295.0) {
                    a->Release();
                    for (auto &x : nargs) tt_VariantClear(&x);
                    return (HRESULT)0x800A13A5u;
                }
                script_arr_set_len(a, script_clamp_arr_len(len));
            } else {
                for (size_t k = 0; k < nargs.size(); k++) {
                    char ib[32]; snprintf(ib, sizeof ib, "%zu", k);
                    a->set_member(ascii_to_u16(ib), nargs[k], false);
                }
                script_arr_set_len(a, nargs.size());
            }
            for (auto &x : nargs) tt_VariantClear(&x);
            out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(a);
            return S_OK;
        }
        if (!vbs && (cexpr == u"String" || cexpr == u"Number" || cexpr == u"Boolean")) {
            auto *inst = script_make_js_obj(st, cexpr);
            if (!inst) { for (auto &a : nargs) tt_VariantClear(&a); return E_OUTOFMEMORY; }
            VARIANT pv; tt_VariantInit(&pv);
            if (cexpr == u"String") {
                std::u16string sv = nargs.empty() ? u"" : script_to_string(nargs[0], false);
                pv.vt = VT_BSTR; pv.bstrVal = alloc_bstr(sv);
                VARIANT lv; tt_VariantInit(&lv); lv.vt = VT_I4; lv.lVal = (LONG)sv.size();
                inst->set_member(u"length", lv, false, false, false, {}, false);
            } else if (cexpr == u"Number") {
                double d = 0.0;
                if (!nargs.empty()) script_to_number(nargs[0], &d, false);
                script_set_number(&pv, d);
            } else {
                pv.vt = VT_BOOL; pv.boolVal = (!nargs.empty() && script_to_bool(nargs[0], false)) ? VARIANT_TRUE : VARIANT_FALSE;
            }
            inst->set_prim(pv);
            tt_VariantClear(&pv);
            for (auto &a : nargs) tt_VariantClear(&a);
            out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(inst);
            return S_OK;
        }
        if (!vbs && (cexpr == u"Error" || cexpr == u"TypeError" || cexpr == u"RangeError" ||
                     cexpr == u"SyntaxError" || cexpr == u"ReferenceError" || cexpr == u"URIError" ||
                     cexpr == u"EvalError" || cexpr == u"RegExpError")) {
            auto *inst = script_make_js_obj(st, u"Error");
            if (!inst) { for (auto &a : nargs) tt_VariantClear(&a); return E_OUTOFMEMORY; }
            std::u16string msg = nargs.empty() ? u"" : script_to_string(nargs[0], false);
            LONG num = 0;
            if (nargs.size() >= 2) {
                double dn = 0.0; script_to_number(nargs[0], &dn, false);
                num = script_to_int32(dn);
                msg = script_to_string(nargs[1], false);
            } else if (nargs.size() == 1 && script_is_numeric_vt(nargs[0].vt)) {
                double dn = 0.0; script_to_number(nargs[0], &dn, false);
                num = script_to_int32(dn);
                msg.clear();
            }
            VARIANT mv; tt_VariantInit(&mv); mv.vt = VT_BSTR; mv.bstrVal = alloc_bstr(msg);
            inst->set_member(u"message", mv, false, false, false, {}, false);
            inst->set_member(u"description", mv, false, false, false, {}, false);
            tt_VariantClear(&mv);
            VARIANT nv; tt_VariantInit(&nv); nv.vt = VT_BSTR; nv.bstrVal = alloc_bstr(cexpr);
            inst->set_member(u"name", nv, false, false, false, {}, false);
            tt_VariantClear(&nv);
            VARIANT numv; tt_VariantInit(&numv); numv.vt = VT_I4; numv.lVal = num;
            inst->set_member(u"number", numv, false, false, false, {}, false);
            for (auto &a : nargs) tt_VariantClear(&a);
            out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(inst);
            return S_OK;
        }
        if (!vbs && cexpr == u"Date") {
            auto *inst = script_make_js_obj(st, u"Date");
            if (!inst) { for (auto &a : nargs) tt_VariantClear(&a); return E_OUTOFMEMORY; }
            double ms = NAN;
            if (nargs.empty()) {
                ms = script_now_ms();
            } else if (nargs.size() == 1) {
                double d = NAN;
                script_to_number(nargs[0], &d, false);
                ms = script_time_clip(d);
            } else {
                auto narg = [&](size_t i, double def) {
                    if (i >= nargs.size()) return def;
                    double d = def; script_to_number(nargs[i], &d, false); return d;
                };
                double y = narg(0, NAN), m = narg(1, NAN);
                double d = narg(2, 1.0), H = narg(3, 0.0), M = narg(4, 0.0), S = narg(5, 0.0), MS = narg(6, 0.0);
                if (std::isfinite(y) && trunc(y) >= 0 && trunc(y) <= 99) y = 1900.0 + trunc(y);
                ms = script_local_to_utc(script_utc_from_parts(y, m, d, H, M, S, MS));
            }
            inst->set_date_ms(ms);
            for (auto &a : nargs) tt_VariantClear(&a);
            out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(inst);
            return S_OK;
        }
        if (!vbs && cexpr == u"Enumerator") {
            auto *inst = script_make_js_obj(st, u"Enumerator");
            if (!inst) { for (auto &a : nargs) tt_VariantClear(&a); return E_OUTOFMEMORY; }
            if (!nargs.empty() && nargs[0].vt == VT_DISPATCH && nargs[0].pdispVal &&
                probe_com_vtable(nargs[0].pdispVal, 7)) {
                VARIANT ev_res;
                tt_VariantInit(&ev_res);
                DISPPARAMS dp0 = {};
                EXCEPINFO ei = {};
                HRESULT ehr = E_FAIL;
                IDispatchEx_ *dex = nullptr;
                if (SUCCEEDED(nargs[0].pdispVal->QueryInterface(IID_IDispatchEx_, (void **)&dex)) &&
                    dex && probe_com_vtable(dex, 9)) {
                    auto *sp = new (std::nothrow) ScriptCallerSP(st, g_script_has_caller, g_script_ext_caller);
                    ehr = dex->InvokeEx(-4 /* DISPID_NEWENUM */, 0, DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_,
                                        &dp0, &ev_res, &ei, sp);
                    if (sp) sp->Release();
                    dex->Release();
                } else {
                    if (dex && probe_com_ptr(dex)) dex->Release();
                    UINT arg_err = 0;
                    ehr = nargs[0].pdispVal->Invoke(-4 /* DISPID_NEWENUM */, IID_NULL_, 0,
                                                    DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_,
                                                    &dp0, &ev_res, &ei, &arg_err);
                }
                if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
                if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
                if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
                if (SUCCEEDED(ehr)) {
                    IUnknown *eu = (ev_res.vt == VT_UNKNOWN) ? ev_res.punkVal
                                 : (ev_res.vt == VT_DISPATCH) ? static_cast<IUnknown *>(ev_res.pdispVal) : nullptr;
                    if (eu && probe_com_vtable(eu, 3)) {
                        IEnumVARIANT_ *iev = nullptr;
                        if (SUCCEEDED(eu->QueryInterface(IID_IEnumVARIANT_, (void **)&iev)) && iev) {
                            if (probe_com_vtable(iev, 7)) inst->enum_init(iev);
                            else iev->Release();
                        }
                    }
                }
                tt_VariantClear(&ev_res);
            }
            for (auto &a : nargs) tt_VariantClear(&a);
            out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(inst);
            return S_OK;
        }
        std::u16string kind = (cexpr == u"Date") ? u"Date" : (cexpr == u"Array") ? u"Array" : u"Object";
        auto *inst = script_make_js_obj(st, kind);
        if (!inst) { for (auto &a : nargs) tt_VariantClear(&a); return E_OUTOFMEMORY; }
        if (vbs && st) {
            VbsClassDef found_cls; bool has_cls = false;
            pthread_mutex_lock(&st->mu);
            for (const auto &cd : st->vbs_classes) {
                if (script_ieq(cd.name, cexpr)) { found_cls = cd; has_cls = true; break; }
            }
            pthread_mutex_unlock(&st->mu);
            if (has_cls) {
                inst->set_custom_type_name(found_cls.name);
                for (const auto &m : found_cls.members) {
                    if (m.is_func) {
                        auto *fn = new (std::nothrow) ScriptDispatchObj(st, u"Function");
                        if (!fn) continue;
                        fn->set_proc(u"", m.params, false, m.name, m.is_sub);
                        VARIANT fv; tt_VariantInit(&fv); fv.vt = VT_DISPATCH; fv.pdispVal = static_cast<IDispatch *>(fn);
                        inst->set_member(m.name, fv, true, true, m.is_sub, m.params);
                        fn->Release();
                    } else {
                        VARIANT ev; tt_VariantInit(&ev);
                        inst->set_member(m.name, ev, true, false, false);
                    }
                }
            }
        }
        if (!vbs && scope) {
            VARIANT ctor; tt_VariantInit(&ctor);
            if (SUCCEEDED(script_eval_expr(scope, st, cexpr, &ctor, depth + 1)) &&
                ctor.vt == VT_DISPATCH && ctor.pdispVal) {
                VARIANT pv; tt_VariantInit(&pv);
                script_get_prop_val(ctor, u"prototype", st, false, &pv);
                if (pv.vt == VT_DISPATCH && pv.pdispVal) {
                    void *raw_proto = nullptr;
                    if (SUCCEEDED(pv.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw_proto)) && raw_proto) {
                        auto *sd_proto = static_cast<ScriptDispatchObj *>(raw_proto);
                        inst->set_proto(sd_proto);
                        sd_proto->Release();
                    }
                }
                tt_VariantClear(&pv);
                /* Call user constructor body with this = inst */
                void *raw_c = nullptr;
                if (SUCCEEDED(ctor.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw_c)) && raw_c) {
                    auto *sd_c = static_cast<ScriptDispatchObj *>(raw_c);
                    int cbid = sd_c->builtin_id();
                    if (cbid == JSB_NONE || cbid == JSB_OBJ_CTOR || cbid == JSB_ERR_CTOR) {
                        VARIANT this_v, cres; tt_VariantInit(&this_v); tt_VariantInit(&cres);
                        this_v.vt = VT_DISPATCH; this_v.pdispVal = static_cast<IDispatch *>(inst);
                        sd_c->call_with_this(&this_v, nargs, &cres, nullptr);
                        if (cres.vt == VT_DISPATCH && cres.pdispVal) {
                            if (cbid == JSB_ERR_CTOR) {
                                void *raw_e = nullptr;
                                if (SUCCEEDED(cres.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw_e)) && raw_e) {
                                    auto *se = static_cast<ScriptDispatchObj *>(raw_e);
                                    VARIANT epv; tt_VariantInit(&epv);
                                    script_get_prop_val(ctor, u"prototype", st, false, &epv);
                                    if (epv.vt == VT_DISPATCH && epv.pdispVal) {
                                        void *rp = nullptr;
                                        if (SUCCEEDED(epv.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &rp)) && rp) {
                                            se->set_proto(static_cast<ScriptDispatchObj *>(rp));
                                            static_cast<ScriptDispatchObj *>(rp)->Release();
                                        }
                                    }
                                    tt_VariantClear(&epv);
                                    se->Release();
                                }
                            }
                            sd_c->Release();
                            inst->Release();
                            tt_VariantClear(&ctor);
                            for (auto &a : nargs) tt_VariantClear(&a);
                            *out = cres;
                            return S_OK;
                        }
                        tt_VariantClear(&cres);
                    }
                    sd_c->Release();
                }
            }
            tt_VariantClear(&ctor);
        }
        for (auto &a : nargs) tt_VariantClear(&a);
        out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(inst);
        return S_OK;
    }

    /* 12. Postfix operations: rightmost top-level .prop, [idx], or (args) */
    {
        /* Find the rightmost top-level postfix boundary */
        size_t last_dot = std::u16string::npos;
        size_t last_lbrk = std::u16string::npos;
        size_t last_lpar = std::u16string::npos;
        int par = 0, brk = 0, brc = 0; char16_t q = 0;
        for (size_t i = 0; i < t.size(); i++) {
            char16_t c = t[i];
            if (q) {
                if (vbs) { if (c == '"') { if (i + 1 < t.size() && t[i + 1] == '"') { i++; continue; } q = 0; } }
                else { if (c == '\\' && i + 1 < t.size()) { i++; continue; } if (c == q) q = 0; }
                continue;
            }
            if (c == '"' || (!vbs && c == '\'')) { q = c; continue; }
            if (par == 0 && brk == 0 && brc == 0) {
                if (c == '.') last_dot = i;
                else if (!vbs && c == '[' && i > 0) last_lbrk = i;
                else if (c == '(' && i > 0) last_lpar = i;
            }
            if (c == '(') par++; else if (c == ')' && par > 0) par--;
            else if (!vbs && c == '[') brk++; else if (!vbs && c == ']' && brk > 0) brk--;
            else if (!vbs && c == '{') brc++; else if (!vbs && c == '}' && brc > 0) brc--;
        }

        /* Case A: ends with ')' and last_lpar is the matching '(' -> call / VBS array index */
        if (t.back() == ')' && last_lpar != std::u16string::npos &&
            (last_dot == std::u16string::npos || last_lpar > last_dot) &&
            (last_lbrk == std::u16string::npos || last_lpar > last_lbrk)) {
            std::u16string callee = script_trim(t.substr(0, last_lpar));
            std::u16string argstr = script_trim(t.substr(last_lpar + 1, t.size() - last_lpar - 2));
            std::vector<VARIANT> args;
            if (!argstr.empty()) {
                std::vector<std::u16string> raw_args;
                script_split_top(argstr, ',', raw_args, vbs);
                for (const auto &ra : raw_args) {
                    VARIANT av; tt_VariantInit(&av);
                    auto tra = script_trim(ra);
                    if (tra.empty()) { av.vt = VT_ERROR; av.scode = (HRESULT)0x80020004; }
                    else {
                        HRESULT ehr = script_eval_expr(scope, st, tra, &av, depth + 1);
                        if (FAILED(ehr)) {
                            tt_VariantClear(&av);
                            for (auto &x : args) tt_VariantClear(&x);
                            return ehr;
                        }
                    }
                    args.push_back(av);
                }
            }
            /* Check if callee is a member expression base.method */
            size_t mdot = std::u16string::npos;
            {
                int mp = 0, mb = 0, mc = 0; char16_t mq = 0;
                for (size_t i = 0; i < callee.size(); i++) {
                    if (script_scan_step(callee, i, mp, mb, mc, mq, vbs)) continue;
                    if (callee[i] == '.') mdot = i;
                }
            }
            if (mdot != std::u16string::npos && mdot > 0 && mdot + 1 < callee.size()) {
                VARIANT base; tt_VariantInit(&base);
                HRESULT hr = script_eval_expr(scope, st, callee.substr(0, mdot), &base, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&base); for (auto &a : args) tt_VariantClear(&a); return hr; }
                std::u16string mname = script_trim(callee.substr(mdot + 1));
                /* Try ScriptDispatchObj / primitive prototype method first (passes `this = base`) */
                bool handled = false;
                if (base.vt == VT_BSTR || (!vbs && (script_is_numeric_vt(base.vt) || base.vt == VT_BOOL))) {
                    VARIANT mfn; tt_VariantInit(&mfn);
                    script_get_prop_val(base, mname, st, vbs, &mfn);
                    if (mfn.vt == VT_DISPATCH && mfn.pdispVal) {
                        void *raw = nullptr;
                        if (SUCCEEDED(mfn.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                            hr = static_cast<ScriptDispatchObj *>(raw)->call_with_this(&base, args, want_res ? out : nullptr, nullptr);
                            static_cast<ScriptDispatchObj *>(raw)->Release();
                            handled = true;
                        }
                    }
                    tt_VariantClear(&mfn);
                } else if (base.vt == VT_DISPATCH && base.pdispVal && probe_com_vtable(base.pdispVal, 7)) {
                    void *raw_b = nullptr;
                    if (SUCCEEDED(base.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw_b)) && raw_b) {
                        auto *bsd = static_cast<ScriptDispatchObj *>(raw_b);
                        VARIANT mfn; tt_VariantInit(&mfn);
                        if (bsd->get_member(mname, &mfn) && mfn.vt == VT_DISPATCH && mfn.pdispVal) {
                            void *raw_f = nullptr;
                            if (SUCCEEDED(mfn.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw_f)) && raw_f) {
                                hr = static_cast<ScriptDispatchObj *>(raw_f)->call_with_this(&base, args, want_res ? out : nullptr, nullptr);
                                static_cast<ScriptDispatchObj *>(raw_f)->Release();
                                handled = true;
                            } else if (probe_com_vtable(mfn.pdispVal, 7)) {
                                WORD cf = want_res ? (DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_) : DISPATCH_METHOD_;
                                hr = script_call_external_disp(st, mfn.pdispVal, &base, args, cf, want_res ? out : nullptr, nullptr);
                                handled = true;
                            }
                        }
                        tt_VariantClear(&mfn);
                        bsd->Release();
                    }
                    if (!handled) {
                        std::vector<VARIANT> rev(args.size());
                        for (size_t i = 0; i < args.size(); i++) rev[i] = args[args.size() - 1 - i];
                        DISPPARAMS dp = {};
                        dp.rgvarg = rev.empty() ? nullptr : rev.data();
                        dp.cArgs = (UINT)rev.size();
                        EXCEPINFO ei = {};
                        WORD cf = want_res ? (DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_) : DISPATCH_METHOD_;
                        IDispatchEx_ *dex = nullptr;
                        if (SUCCEEDED(base.pdispVal->QueryInterface(IID_IDispatchEx_, (void **)&dex)) && dex && probe_com_vtable(dex, 9)) {
                            BSTR bn = alloc_bstr(mname);
                            DISPID pid = -1;
                            if (bn && SUCCEEDED(dex->GetDispID(bn, script_host_grfdex(st, vbs ? 0x8u : 0x1u), &pid))) {
                                auto *sp = new (std::nothrow) ScriptCallerSP(st, g_script_has_caller, g_script_ext_caller);
                                hr = dex->InvokeEx(pid, 0, cf, &dp, want_res ? out : nullptr, &ei, sp);
                                if (sp) sp->Release();
                            }
                            if (bn) tt_SysFreeString(bn);
                            dex->Release();
                        } else {
                            if (dex && probe_com_ptr(dex)) dex->Release();
                            WCHAR *wn = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(mname.c_str()));
                            DISPID pid = -1;
                            if (SUCCEEDED(base.pdispVal->GetIDsOfNames(IID_NULL_, &wn, 1, 0, &pid)))
                                hr = base.pdispVal->Invoke(pid, IID_NULL_, 0, cf, &dp, want_res ? out : nullptr, &ei, nullptr);
                        }
                        if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
                        if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
                        if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
                        handled = true;
                    }
                }
                tt_VariantClear(&base);
                for (auto &a : args) tt_VariantClear(&a);
                return hr;
            }

            /* Simple callee(args) */
            if (callee == u"CollectGarbage") { for (auto &a : args) tt_VariantClear(&a); return S_OK; }
            if (vbs) {
                HRESULT bhr = S_OK;
                if (script_eval_vbs_builtin(scope, st, callee, args, want_res ? out : nullptr, &bhr, depth)) {
                    for (auto &a : args) tt_VariantClear(&a);
                    return bhr;
                }
            }
            bool host_found = false;
            HRESULT hr = script_invoke_host_global(st, callee, args, want_res ? out : nullptr, &host_found);
            if (!host_found && scope) {
                VARIANT fn; tt_VariantInit(&fn);
                if (SUCCEEDED(script_eval_expr(scope, st, callee, &fn, depth + 1))) {
                    if (vbs && (fn.vt & VT_ARRAY) && !args.empty() && script_sa_is_variant(fn.parray, (UINT)args.size())) {
                        /* VBScript SafeArray indexing: arr(i) */
                        auto sage = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, LONG *, void *)>("oleaut32", "SafeArrayGetElement");
                        std::vector<LONG> idxs(args.size());
                        for (size_t i = 0; i < args.size(); i++) {
                            double d = 0.0; script_to_number(args[i], &d, true);
                            idxs[i] = script_double_to_long(d);
                        }
                        if (sage && want_res) sage(fn.parray, idxs.data(), out);
                    } else if (fn.vt == VT_DISPATCH && fn.pdispVal && probe_com_vtable(fn.pdispVal, 7)) {
                        void *raw = nullptr;
                        if (SUCCEEDED(fn.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                            hr = static_cast<ScriptDispatchObj *>(raw)->call_with_this(nullptr, args, want_res ? out : nullptr, nullptr);
                            static_cast<ScriptDispatchObj *>(raw)->Release();
                        } else {
                            WORD cf = want_res ? (DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_) : DISPATCH_METHOD_;
                            hr = script_call_external_disp(st, fn.pdispVal, nullptr, args, cf, want_res ? out : nullptr, nullptr);
                        }
                    }
                }
                tt_VariantClear(&fn);
            }
            for (auto &a : args) tt_VariantClear(&a);
            return hr;
        }

        /* Case B: ends with ']' and last_lbrk is rightmost -> base[key] */
        if (!vbs && t.back() == ']' && last_lbrk != std::u16string::npos &&
            (last_dot == std::u16string::npos || last_lbrk > last_dot)) {
            VARIANT base, kv; tt_VariantInit(&base); tt_VariantInit(&kv);
            script_eval_expr(scope, st, t.substr(0, last_lbrk), &base, depth + 1);
            script_eval_expr(scope, st, t.substr(last_lbrk + 1, t.size() - last_lbrk - 2), &kv, depth + 1);
            if (base.vt == VT_BSTR) {
                std::u16string s = script_to_string(base, false);
                double idx = 0.0;
                if (script_to_number(kv, &idx, false) && std::isfinite(idx) && idx >= 0.0 && idx < (double)s.size()) {
                    out->vt = VT_BSTR; out->bstrVal = alloc_bstr(s.substr((size_t)idx, 1));
                }
            } else {
                script_get_prop_val(base, script_to_string(kv, false), st, false, out);
            }
            tt_VariantClear(&base); tt_VariantClear(&kv);
            return S_OK;
        }

        /* Case C: base.prop */
        if (last_dot != std::u16string::npos && last_dot > 0 && last_dot + 1 < t.size()) {
            VARIANT base; tt_VariantInit(&base);
            script_eval_expr(scope, st, t.substr(0, last_dot), &base, depth + 1);
            std::u16string prop = script_trim(t.substr(last_dot + 1));
            HRESULT hr = script_get_prop_val(base, prop, st, vbs, out);
            tt_VariantClear(&base);
            return hr;
        }
    }

    /* 13. Identifier lookup */
    if (scope && script_is_ident_start(t[0])) {
        if (!vbs && t == u"eval" && scope->kind() == u"CallFrame") {
            auto *ev = new (std::nothrow) ScriptDispatchObj(st, u"Function");
            if (!ev) return E_OUTOFMEMORY;
            ev->set_builtin_eval(scope);
            out->vt = VT_DISPATCH; out->pdispVal = static_cast<IDispatch *>(ev);
            return S_OK;
        }
        if (vbs && script_vbs_const_lookup(t, out)) return S_OK;
        if (scope->get_member(t, out)) return S_OK;
        if (st) {
            ComBox<ScriptDispatchObj> gs;
            pthread_mutex_lock(&st->mu);
            gs = st->global_scope.lock();
            pthread_mutex_unlock(&st->mu);
            if (gs && gs->ptr != scope && gs->ptr->get_member(t, out)) return S_OK;
            if (vbs) {
                /* 0-arg VBScript builtins called without parens (GetLocale, Now, Date, Time, ScriptEngine...) */
                HRESULT bhr = S_OK;
                if (script_eval_vbs_builtin(scope, st, t, {}, want_res ? out : nullptr, &bhr, depth))
                    return bhr;
            }
            if (script_get_host_ident(st, t, out)) return S_OK;
        }
    }
    return S_OK;
}

static HRESULT script_eval_expr(ScriptDispatchObj *scope, const std::shared_ptr<ScriptRuntimeState> &st,
                                const std::u16string &raw, VARIANT *out, int depth)
{
    if (!out) {
        VARIANT sink;
        tt_VariantInit(&sink);
        HRESULT hr = script_eval_expr_impl(scope, st, raw, &sink, false, depth);
        tt_VariantClear(&sink);
        return hr;
    }
    return script_eval_expr_impl(scope, st, raw, out, true, depth);
}

static void js_skip_ws_comments(const std::u16string &code, size_t &i)
{
    size_t n = code.size();
    while (i < n) {
        while (i < n && (code[i] == ' ' || code[i] == '\t' || code[i] == '\r' || code[i] == '\n' || code[i] == ';')) i++;
        if (i + 1 < n && code[i] == '/' && code[i + 1] == '/') {
            while (i < n && code[i] != '\n') i++;
            continue;
        }
        if (i + 1 < n && code[i] == '/' && code[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(code[i] == '*' && code[i + 1] == '/')) i++;
            i = (i + 1 < n) ? i + 2 : n;
            continue;
        }
        break;
    }
}

static bool js_read_balanced(const std::u16string &code, size_t &i, char16_t open_c, char16_t close_c, std::u16string *inner)
{
    js_skip_ws_comments(code, i);
    size_t n = code.size();
    if (i >= n || code[i] != open_c) return false;
    size_t start = i + 1;
    int d = 0; char16_t q = 0;
    for (; i < n; i++) {
        char16_t c = code[i];
        if (q) { if (c == '\\' && i + 1 < n) { i++; continue; } if (c == q) q = 0; continue; }
        if (c == '"' || c == '\'') { q = c; continue; }
        if (c == '/' && i + 1 < n && code[i + 1] == '/') { while (i < n && code[i] != '\n') i++; continue; }
        if (c == '/' && i + 1 < n && code[i + 1] == '*') { i += 2; while (i + 1 < n && !(code[i] == '*' && code[i + 1] == '/')) i++; if (i + 1 < n) i++; continue; }
        if (c == open_c) d++;
        else if (c == close_c) { if (--d == 0) { if (inner) *inner = code.substr(start, i - start); i++; return true; } }
    }
    return false;
}

static std::u16string js_read_stmt(const std::u16string &code, size_t &i, int depth = 0)
{
    if (depth > 48) { i = code.size(); return u""; }
    js_skip_ws_comments(code, i);
    size_t n = code.size();
    if (i >= n) return u"";
    if (code[i] == '{') {
        std::u16string blk;
        if (js_read_balanced(code, i, '{', '}', &blk)) return u"{" + blk + u"}";
        return u"";
    }
    size_t start = i;
    /* Handle nested control-flow header as a single statement (e.g. else if (...) stmt) */
    auto starts_kw = [&](const char16_t *kw, size_t len) {
        return i + len <= n && code.compare(i, len, kw, len) == 0 && (i + len == n || !script_is_ident_char(code[i + len]));
    };
    if (starts_kw(u"if", 2) || starts_kw(u"for", 3) || starts_kw(u"while", 5) || starts_kw(u"with", 4)) {
        bool is_if = starts_kw(u"if", 2);
        while (i < n && script_is_ident_char(code[i])) i++;
        std::u16string hdr;
        if (js_read_balanced(code, i, '(', ')', &hdr)) {
            (void)js_read_stmt(code, i, depth + 1);
            if (is_if) {
                size_t save = i;
                js_skip_ws_comments(code, i);
                if (i + 4 <= n && code.compare(i, 4, u"else") == 0 && (i + 4 == n || !script_is_ident_char(code[i + 4]))) {
                    i += 4;
                    (void)js_read_stmt(code, i, depth + 1);
                } else {
                    i = save;
                }
            }
            return script_trim(code.substr(start, i - start));
        }
        i = start;
    }
    int par = 0, brk = 0, brc = 0;
    char16_t q = 0;
    while (i < n) {
        char16_t c = code[i];
        if (q) { if (c == '\\' && i + 1 < n) { i += 2; continue; } if (c == q) q = 0; i++; continue; }
        if (c == '"' || c == '\'') { q = c; i++; continue; }
        if (c == '/' && i + 1 < n && code[i + 1] == '/') { while (i < n && code[i] != '\n') i++; continue; }
        if (c == '/' && i + 1 < n && code[i + 1] == '*') { i += 2; while (i + 1 < n && !(code[i] == '*' && code[i + 1] == '/')) i++; i = (i + 1 < n) ? i + 2 : n; continue; }
        if (c == '(') par++; else if (c == ')' && par > 0) par--;
        else if (c == '[') brk++; else if (c == ']' && brk > 0) brk--;
        else if (c == '{') brc++; else if (c == '}' && brc > 0) brc--;
        else if ((c == ';' || c == '\n') && par == 0 && brk == 0 && brc == 0) {
            std::u16string res = script_trim(code.substr(start, i - start));
            i++;
            return res;
        }
        i++;
    }
    return script_trim(code.substr(start, i - start));
}

static void vbs_split_lines(const std::u16string &code, std::vector<std::u16string> &lines)
{
    /* First join physical lines connected with trailing '_' line-continuation */
    std::vector<std::u16string> phys;
    size_t pos = 0;
    while (pos <= code.size()) {
        size_t nl = code.find_first_of(u"\r\n", pos);
        std::u16string ln = (nl == std::u16string::npos) ? code.substr(pos) : code.substr(pos, nl - pos);
        if (!phys.empty()) {
            std::u16string &prev = phys.back();
            std::u16string pt = script_trim(prev);
            if (!pt.empty() && pt.back() == '_' && (pt.size() == 1 || pt[pt.size() - 2] == ' ' || pt[pt.size() - 2] == '\t')) {
                prev = pt.substr(0, pt.size() - 1) + u" " + ln;
            } else {
                phys.push_back(std::move(ln));
            }
        } else {
            phys.push_back(std::move(ln));
        }
        if (nl == std::u16string::npos) break;
        if (code[nl] == '\r' && nl + 1 < code.size() && code[nl + 1] == '\n') pos = nl + 2;
        else pos = nl + 1;
    }
    for (const auto &raw : phys) {
        /* Strip trailing ' comment outside "..." strings (respecting "" escapes), and split ':' unless single-line If */
        std::u16string clean;
        bool in_q = false;
        for (size_t i = 0; i < raw.size(); i++) {
            char16_t c = raw[i];
            if (in_q) {
                clean.push_back(c);
                if (c == '"') {
                    if (i + 1 < raw.size() && raw[i + 1] == '"') { clean.push_back('"'); i++; }
                    else in_q = false;
                }
                continue;
            }
            if (c == '"') { in_q = true; clean.push_back(c); continue; }
            if (c == '\'') break;
            clean.push_back(c);
        }
        std::u16string tc = script_trim(clean);
        if (tc.empty()) continue;
        if (tc.size() >= 3 && script_ieq(tc.substr(0, 3), u"rem") && (tc.size() == 3 || !script_is_ident_char(tc[3]))) continue;
        /* Keep single-line If ... Then <stmt> intact on one line so Else/colons stay inside its branch */
        if (tc.size() > 3 && script_ieq(tc.substr(0, 3), u"if ") ) {
            lines.push_back(std::move(tc));
            continue;
        }
        /* Split top-level ':' */
        in_q = false;
        size_t seg = 0;
        for (size_t i = 0; i < tc.size(); i++) {
            char16_t c = tc[i];
            if (in_q) {
                if (c == '"') { if (i + 1 < tc.size() && tc[i + 1] == '"') i++; else in_q = false; }
                continue;
            }
            if (c == '"') { in_q = true; continue; }
            if (c == ':') {
                std::u16string part = script_trim(tc.substr(seg, i - seg));
                if (!part.empty()) lines.push_back(std::move(part));
                seg = i + 1;
            }
        }
        std::u16string tail = script_trim(tc.substr(seg));
        if (!tail.empty()) lines.push_back(std::move(tail));
    }
}

static size_t vbs_find_kw(const std::u16string &ln, const char16_t *kw, size_t kw_len, size_t start = 0)
{
    int par = 0, brk = 0, brc = 0; char16_t q = 0;
    for (size_t i = start; i < ln.size(); i++) {
        if (script_scan_step(ln, i, par, brk, brc, q, true)) continue;
        if (script_is_kw_at(ln, i, kw, kw_len, true)) return i;
    }
    return std::u16string::npos;
}

static HRESULT vbs_eval_lines(ScriptDispatchObj *scope, const std::shared_ptr<ScriptRuntimeState> &st,
                              const std::vector<std::u16string> &lines, size_t start_i, size_t end_i,
                              ScriptFlow *flow, int depth)
{
    if (depth > 32 || !scope) return S_OK;
    bool in_class = false;
    VbsClassDef cur_cls;
    bool in_cls_proc = false;
    std::u16string cur_cls_end;
    bool in_proc = false;
    std::u16string cur_proc_name, cur_proc_body;
    std::vector<std::u16string> cur_proc_params;
    bool cur_proc_is_sub = false;

    for (size_t li = start_i; li < end_i; li++) {
        if (flow && flow->kind != ScriptFlow::NONE) return S_OK;
        std::u16string ln = script_trim(lines[li]);
        if (ln.empty() || ln[0] == '\'') continue;

        if (in_class) {
            if (script_ieq(ln, u"end class")) {
                if (st && !cur_cls.name.empty()) {
                    pthread_mutex_lock(&st->mu);
                    bool updated = false;
                    for (auto &c : st->vbs_classes) {
                        if (script_ieq(c.name, cur_cls.name)) { c = cur_cls; updated = true; break; }
                    }
                    if (!updated) st->vbs_classes.push_back(cur_cls);
                    pthread_mutex_unlock(&st->mu);
                }
                cur_cls = {};
                in_class = false; in_cls_proc = false;
                continue;
            }
            if (in_cls_proc) {
                if (script_ieq(ln, cur_cls_end)) in_cls_proc = false;
                continue;
            }
            bool is_priv = false;
            std::u16string cr = ln;
            if (cr.size() > 7 && script_ieq(cr.substr(0, 7), u"public ")) cr = script_trim(cr.substr(7));
            else if (cr.size() > 8 && script_ieq(cr.substr(0, 8), u"private ")) { is_priv = true; cr = script_trim(cr.substr(8)); }
            if (cr.size() > 8 && script_ieq(cr.substr(0, 8), u"default ")) cr = script_trim(cr.substr(8));
            bool is_sub = cr.size() > 4 && script_ieq(cr.substr(0, 4), u"sub ");
            bool is_fn = cr.size() > 9 && script_ieq(cr.substr(0, 9), u"function ");
            bool is_prop = cr.size() > 9 && script_ieq(cr.substr(0, 9), u"property ");
            if (is_sub || is_fn || is_prop) {
                std::u16string hdr = script_trim(cr.substr(is_sub ? 4 : 9));
                if (is_prop) {
                    if (hdr.size() > 4 && (script_ieq(hdr.substr(0, 4), u"get ") ||
                                           script_ieq(hdr.substr(0, 4), u"let ") ||
                                           script_ieq(hdr.substr(0, 4), u"set ")))
                        hdr = script_trim(hdr.substr(4));
                    cur_cls_end = u"end property";
                } else {
                    cur_cls_end = is_sub ? u"end sub" : u"end function";
                }
                in_cls_proc = true;
                if (!is_priv) {
                    size_t lp = hdr.find('(');
                    size_t sp = hdr.find_first_of(u" \t(");
                    std::u16string mn = script_trim(sp == std::u16string::npos ? hdr : hdr.substr(0, sp));
                    std::vector<std::u16string> mp;
                    if (lp != std::u16string::npos) {
                        size_t rp = hdr.find(')', lp + 1);
                        if (rp != std::u16string::npos) {
                            std::vector<std::u16string> ps;
                            script_split_top(hdr.substr(lp + 1, rp - lp - 1), ',', ps, true);
                            for (auto &p : ps) {
                                auto tp = script_trim(p);
                                if (tp.size() > 6 && (script_ieq(tp.substr(0, 6), u"byval ") || script_ieq(tp.substr(0, 6), u"byref ")))
                                    tp = script_trim(tp.substr(6));
                                if (!tp.empty()) mp.push_back(std::move(tp));
                            }
                        }
                    }
                    if (!mn.empty()) {
                        bool dup = false;
                        for (const auto &em : cur_cls.members) if (script_ieq(em.name, mn)) { dup = true; break; }
                        if (!dup) cur_cls.members.push_back({ std::move(mn), true, is_sub, std::move(mp) });
                    }
                }
                continue;
            }
            if (!is_priv) {
                std::u16string vdecl = cr;
                if (vdecl.size() > 4 && script_ieq(vdecl.substr(0, 4), u"dim ")) vdecl = script_trim(vdecl.substr(4));
                std::vector<std::u16string> ds;
                script_split_top(vdecl, ',', ds, true);
                for (auto &d : ds) {
                    auto td = script_trim(d);
                    size_t lp = td.find('(');
                    if (lp != std::u16string::npos) td = script_trim(td.substr(0, lp));
                    if (!td.empty() && script_is_ident_start(td[0])) {
                        bool ok_id = true;
                        for (char16_t c : td) if (!script_is_ident_char(c)) { ok_id = false; break; }
                        if (ok_id) {
                            bool dup = false;
                            for (const auto &em : cur_cls.members) if (script_ieq(em.name, td)) { dup = true; break; }
                            if (!dup) cur_cls.members.push_back({ std::move(td), false, false, {} });
                        }
                    }
                }
            }
            continue;
        }
        if (in_proc) {
            if ((cur_proc_is_sub && script_ieq(ln, u"end sub")) ||
                (!cur_proc_is_sub && script_ieq(ln, u"end function"))) {
                auto *fn = new (std::nothrow) ScriptDispatchObj(st, u"Function");
                if (fn) {
                    fn->set_proc(cur_proc_body, cur_proc_params, false, cur_proc_name, cur_proc_is_sub);
                    VARIANT fv; tt_VariantInit(&fv); fv.vt = VT_DISPATCH; fv.pdispVal = static_cast<IDispatch *>(fn);
                    scope->set_member(cur_proc_name, fv, true, true, cur_proc_is_sub, cur_proc_params);
                    fn->Release();
                }
                in_proc = false; cur_proc_body.clear(); cur_proc_params.clear(); cur_proc_name.clear();
            } else {
                if (!cur_proc_body.empty()) cur_proc_body.push_back('\n');
                cur_proc_body.append(ln);
            }
            continue;
        }
        if (script_ieq(ln, u"option explicit")) {
            if (st) { pthread_mutex_lock(&st->mu); st->option_explicit = true; pthread_mutex_unlock(&st->mu); }
            continue;
        }
        if (script_ieq(ln, u"on error resume next")) {
            if (st) {
                pthread_mutex_lock(&st->mu);
                st->on_error_resume_next = true;
                st->err_number = 0; st->err_source.clear(); st->err_desc.clear();
                pthread_mutex_unlock(&st->mu);
            }
            continue;
        }
        if (script_ieq(ln, u"on error goto 0")) {
            if (st) {
                pthread_mutex_lock(&st->mu);
                st->on_error_resume_next = false;
                st->err_number = 0; st->err_source.clear(); st->err_desc.clear();
                pthread_mutex_unlock(&st->mu);
            }
            continue;
        }
        if (script_ieq(ln, u"exit sub") || script_ieq(ln, u"exit function")) {
            if (flow) flow->kind = ScriptFlow::RETURN;
            return S_OK;
        }
        if (script_ieq(ln, u"exit for") || script_ieq(ln, u"exit do")) {
            if (flow) flow->kind = ScriptFlow::BREAK;
            return S_OK;
        }
        if (ln.size() > 6 && script_ieq(ln.substr(0, 6), u"class ")) {
            in_class = true; in_cls_proc = false; cur_cls = {};
            cur_cls.name = script_trim(ln.substr(6));
            continue;
        }

        /* Strip optional Public/Private prefix */
        std::u16string rest = ln;
        if (rest.size() > 7 && script_ieq(rest.substr(0, 7), u"public ")) rest = script_trim(rest.substr(7));
        else if (rest.size() > 8 && script_ieq(rest.substr(0, 8), u"private ")) rest = script_trim(rest.substr(8));
        if ((rest.size() > 4 && script_ieq(rest.substr(0, 4), u"sub ")) ||
            (rest.size() > 9 && script_ieq(rest.substr(0, 9), u"function "))) {
            cur_proc_is_sub = script_ieq(rest.substr(0, 4), u"sub ");
            std::u16string hdr = script_trim(rest.substr(cur_proc_is_sub ? 4 : 9));
            size_t lp = hdr.find('(');
            size_t sp = hdr.find_first_of(u" \t(");
            cur_proc_name = script_trim(sp == std::u16string::npos ? hdr : hdr.substr(0, sp));
            cur_proc_params.clear();
            if (lp != std::u16string::npos) {
                size_t rp = hdr.find(')', lp + 1);
                if (rp != std::u16string::npos) {
                    std::vector<std::u16string> ps;
                    script_split_top(hdr.substr(lp + 1, rp - lp - 1), ',', ps, true);
                    for (auto &p : ps) {
                        auto tp = script_trim(p);
                        if (tp.size() > 6 && (script_ieq(tp.substr(0, 6), u"byval ") || script_ieq(tp.substr(0, 6), u"byref ")))
                            tp = script_trim(tp.substr(6));
                        if (!tp.empty()) cur_proc_params.push_back(std::move(tp));
                    }
                }
            }
            in_proc = true;
            continue;
        }

        /* If ... Then ... [ElseIf ... Then ...] [Else ...] [End If] */
        if (rest.size() > 3 && script_ieq(rest.substr(0, 3), u"if ") ) {
            size_t th = vbs_find_kw(rest, u"then", 4, 3);
            if (th != std::u16string::npos) {
                std::u16string cond_s = script_trim(rest.substr(3, th - 3));
                std::u16string after_th = script_trim(rest.substr(th + 4));
                if (!after_th.empty()) {
                    /* Single-line If cond Then stmt1 [: stmt2] [Else stmt3] */
                    VARIANT cv; tt_VariantInit(&cv);
                    HRESULT hr = script_eval_expr(scope, st, cond_s, &cv, depth + 1);
                    if (FAILED(hr)) { tt_VariantClear(&cv); return hr; }
                    bool take = script_to_bool(cv, true);
                    tt_VariantClear(&cv);
                    size_t ep = vbs_find_kw(after_th, u"else", 4, 0);
                    std::u16string branch = take ? (ep == std::u16string::npos ? after_th : script_trim(after_th.substr(0, ep)))
                                                 : (ep == std::u16string::npos ? u"" : script_trim(after_th.substr(ep + 4)));
                    if (!branch.empty()) {
                        std::vector<std::u16string> sub_lines;
                        vbs_split_lines(branch, sub_lines);
                        hr = vbs_eval_lines(scope, st, sub_lines, 0, sub_lines.size(), flow, depth + 1);
                        if (FAILED(hr)) return hr;
                    }
                    continue;
                }
                /* Multi-line If ... ElseIf ... Else ... End If */
                struct VbsIfBranch { std::u16string cond; size_t b_start; size_t b_end; bool is_else; };
                std::vector<VbsIfBranch> branches;
                branches.push_back({ cond_s, li + 1, end_i, false });
                int nest = 0;
                size_t j = li + 1;
                for (; j < end_i; j++) {
                    std::u16string lj = script_trim(lines[j]);
                    if (lj.size() > 3 && script_ieq(lj.substr(0, 3), u"if ")) {
                        size_t th2 = vbs_find_kw(lj, u"then", 4, 3);
                        if (th2 != std::u16string::npos && script_trim(lj.substr(th2 + 4)).empty()) nest++;
                    } else if (script_ieq(lj, u"end if")) {
                        if (nest == 0) { branches.back().b_end = j; break; }
                        nest--;
                    } else if (nest == 0 && lj.size() > 7 && script_ieq(lj.substr(0, 7), u"elseif ")) {
                        size_t th2 = vbs_find_kw(lj, u"then", 4, 7);
                        branches.back().b_end = j;
                        std::u16string ec = th2 != std::u16string::npos ? script_trim(lj.substr(7, th2 - 7)) : u"";
                        branches.push_back({ ec, j + 1, end_i, false });
                    } else if (nest == 0 && script_ieq(lj, u"else")) {
                        branches.back().b_end = j;
                        branches.push_back({ u"", j + 1, end_i, true });
                    }
                }
                li = j;
                for (const auto &br : branches) {
                    bool run = br.is_else;
                    if (!run) {
                        VARIANT cv; tt_VariantInit(&cv);
                        HRESULT hr = script_eval_expr(scope, st, br.cond, &cv, depth + 1);
                        if (FAILED(hr)) { tt_VariantClear(&cv); return hr; }
                        run = script_to_bool(cv, true);
                        tt_VariantClear(&cv);
                    }
                    if (run) {
                        HRESULT hr = vbs_eval_lines(scope, st, lines, br.b_start, br.b_end, flow, depth + 1);
                        if (FAILED(hr)) return hr;
                        break;
                    }
                }
                continue;
            }
        }

        /* For ... Next (For i = a To b [Step s] OR For Each x In col) */
        if (rest.size() > 4 && script_ieq(rest.substr(0, 4), u"for ")) {
            int nest = 0;
            size_t j = li + 1;
            for (; j < end_i; j++) {
                std::u16string lj = script_trim(lines[j]);
                if (lj.size() > 4 && script_ieq(lj.substr(0, 4), u"for ")) nest++;
                else if (script_ieq(lj, u"next") || (lj.size() > 5 && script_ieq(lj.substr(0, 5), u"next "))) {
                    if (nest == 0) break;
                    nest--;
                }
            }
            size_t body_s = li + 1, body_e = j;
            li = j;
            std::u16string fhdr = script_trim(rest.substr(4));
            if (fhdr.size() > 5 && script_ieq(fhdr.substr(0, 5), u"each ")) {
                std::u16string er = script_trim(fhdr.substr(5));
                size_t in_p = vbs_find_kw(er, u"in", 2, 0);
                if (in_p != std::u16string::npos) {
                    std::u16string vnm = script_trim(er.substr(0, in_p));
                    VARIANT col; tt_VariantInit(&col);
                    script_eval_expr(scope, st, er.substr(in_p + 2), &col, depth + 1);
                    std::vector<VARIANT> items;
                    if ((col.vt & VT_ARRAY) && script_sa_is_variant(col.parray, 1)) {
                        auto saglb = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *)>("oleaut32", "SafeArrayGetLBound");
                        auto sagub = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *)>("oleaut32", "SafeArrayGetUBound");
                        auto sage = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, LONG *, void *)>("oleaut32", "SafeArrayGetElement");
                        LONG lb = 0, ub = -1;
                        if (saglb && sagub && sage && SUCCEEDED(saglb(col.parray, 1, &lb)) && SUCCEEDED(sagub(col.parray, 1, &ub))) {
                            for (int64_t k = lb; k <= ub && items.size() < 10000; k++) {
                                LONG idx = (LONG)k;
                                VARIANT iv; tt_VariantInit(&iv);
                                if (SUCCEEDED(sage(col.parray, &idx, &iv))) items.push_back(iv);
                                else tt_VariantClear(&iv);
                            }
                        }
                    } else if (col.vt == VT_DISPATCH && col.pdispVal && probe_com_vtable(col.pdispVal, 7)) {
                        DISPPARAMS dp0 = {}; VARIANT ev; tt_VariantInit(&ev);
                        if (SUCCEEDED(col.pdispVal->Invoke(-4 /* DISPID_NEWENUM */, IID_NULL_, 0, DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_, &dp0, &ev, nullptr, nullptr)) &&
                            (ev.vt == VT_UNKNOWN || ev.vt == VT_DISPATCH) && ev.punkVal) {
                            IEnumVARIANT_ *en = nullptr;
                            if (SUCCEEDED(ev.punkVal->QueryInterface(IID_IEnumVARIANT_, (void **)&en)) && en) {
                                for (int k = 0; k < 10000; k++) {
                                    VARIANT iv; tt_VariantInit(&iv); ULONG got = 0;
                                    if (en->Next(1, &iv, &got) != S_OK || got == 0) { tt_VariantClear(&iv); break; }
                                    items.push_back(iv);
                                }
                                en->Release();
                            }
                        }
                        tt_VariantClear(&ev);
                    }
                    tt_VariantClear(&col);
                    for (auto &iv : items) {
                        scope->set_member(vnm, iv, true);
                        ScriptFlow lf;
                        HRESULT hr = vbs_eval_lines(scope, st, lines, body_s, body_e, &lf, depth + 1);
                        if (FAILED(hr)) { for (auto &x : items) tt_VariantClear(&x); return hr; }
                        if (lf.kind == ScriptFlow::BREAK) break;
                        if (lf.kind == ScriptFlow::RETURN) {
                            if (flow) { flow->kind = ScriptFlow::RETURN; tt_VariantCopy(&flow->val, &lf.val); }
                            break;
                        }
                    }
                    for (auto &x : items) tt_VariantClear(&x);
                }
            } else {
                size_t eq = fhdr.find('=');
                size_t to_p = vbs_find_kw(fhdr, u"to", 2, eq == std::u16string::npos ? 0 : eq + 1);
                if (eq != std::u16string::npos && to_p != std::u16string::npos) {
                    std::u16string vnm = script_trim(fhdr.substr(0, eq));
                    size_t st_p = vbs_find_kw(fhdr, u"step", 4, to_p + 2);
                    std::u16string s_expr = script_trim(fhdr.substr(eq + 1, to_p - eq - 1));
                    std::u16string e_expr = script_trim(st_p == std::u16string::npos ? fhdr.substr(to_p + 2) : fhdr.substr(to_p + 2, st_p - to_p - 2));
                    std::u16string step_expr = st_p == std::u16string::npos ? u"1" : script_trim(fhdr.substr(st_p + 4));
                    VARIANT sv, ev, stv; tt_VariantInit(&sv); tt_VariantInit(&ev); tt_VariantInit(&stv);
                    script_eval_expr(scope, st, s_expr, &sv, depth + 1);
                    script_eval_expr(scope, st, e_expr, &ev, depth + 1);
                    script_eval_expr(scope, st, step_expr, &stv, depth + 1);
                    double cur = 0.0, lim = 0.0, step = 1.0;
                    script_to_number(sv, &cur, true); script_to_number(ev, &lim, true); script_to_number(stv, &step, true);
                    tt_VariantClear(&sv); tt_VariantClear(&ev); tt_VariantClear(&stv);
                    for (int iter = 0; iter < 100000; iter++) {
                        if (step >= 0.0 ? (cur > lim) : (cur < lim)) break;
                        VARIANT cv; script_set_number(&cv, cur, true);
                        scope->set_member(vnm, cv, true);
                        ScriptFlow lf;
                        HRESULT hr = vbs_eval_lines(scope, st, lines, body_s, body_e, &lf, depth + 1);
                        if (FAILED(hr)) return hr;
                        if (lf.kind == ScriptFlow::BREAK) break;
                        if (lf.kind == ScriptFlow::RETURN) {
                            if (flow) { flow->kind = ScriptFlow::RETURN; tt_VariantCopy(&flow->val, &lf.val); }
                            return S_OK;
                        }
                        VARIANT nv; tt_VariantInit(&nv);
                        if (scope->get_member(vnm, &nv)) script_to_number(nv, &cur, true);
                        tt_VariantClear(&nv);
                        cur += step;
                    }
                    VARIANT cv; script_set_number(&cv, cur, true);
                    scope->set_member(vnm, cv, true);
                }
            }
            continue;
        }

        /* Do [While|Until cond] ... Loop [While|Until cond] */
        if (script_ieq(rest, u"do") || (rest.size() > 3 && script_ieq(rest.substr(0, 3), u"do "))) {
            int nest = 0;
            size_t j = li + 1;
            for (; j < end_i; j++) {
                std::u16string lj = script_trim(lines[j]);
                if (script_ieq(lj, u"do") || (lj.size() > 3 && script_ieq(lj.substr(0, 3), u"do "))) nest++;
                else if (script_ieq(lj, u"loop") || (lj.size() > 5 && script_ieq(lj.substr(0, 5), u"loop "))) {
                    if (nest == 0) break;
                    nest--;
                }
            }
            size_t body_s = li + 1, body_e = j;
            std::u16string loop_ln = j < end_i ? script_trim(lines[j]) : u"";
            li = j;
            std::u16string pre = rest.size() > 3 ? script_trim(rest.substr(3)) : u"";
            std::u16string post = loop_ln.size() > 5 ? script_trim(loop_ln.substr(5)) : u"";
            auto check_du = [&](const std::u16string &cl) -> bool {
                if (cl.empty()) return true;
                bool until = false; std::u16string ce;
                if (cl.size() > 6 && script_ieq(cl.substr(0, 6), u"while ")) ce = cl.substr(6);
                else if (cl.size() > 6 && script_ieq(cl.substr(0, 6), u"until ")) { until = true; ce = cl.substr(6); }
                else return true;
                VARIANT cv; tt_VariantInit(&cv);
                script_eval_expr(scope, st, ce, &cv, depth + 1);
                bool b = script_to_bool(cv, true);
                tt_VariantClear(&cv);
                return until ? !b : b;
            };
            for (int iter = 0; iter < 100000; iter++) {
                if (!pre.empty() && !check_du(pre)) break;
                ScriptFlow lf;
                HRESULT hr = vbs_eval_lines(scope, st, lines, body_s, body_e, &lf, depth + 1);
                if (FAILED(hr)) return hr;
                if (lf.kind == ScriptFlow::BREAK) break;
                if (lf.kind == ScriptFlow::RETURN) {
                    if (flow) { flow->kind = ScriptFlow::RETURN; tt_VariantCopy(&flow->val, &lf.val); }
                    return S_OK;
                }
                if (!post.empty() && !check_du(post)) break;
            }
            continue;
        }

        /* While cond ... Wend */
        if (rest.size() > 6 && script_ieq(rest.substr(0, 6), u"while ")) {
            int nest = 0; size_t j = li + 1;
            for (; j < end_i; j++) {
                std::u16string lj = script_trim(lines[j]);
                if (lj.size() > 6 && script_ieq(lj.substr(0, 6), u"while ")) nest++;
                else if (script_ieq(lj, u"wend")) { if (nest == 0) break; nest--; }
            }
            size_t body_s = li + 1, body_e = j;
            std::u16string ce = script_trim(rest.substr(6));
            li = j;
            for (int iter = 0; iter < 100000; iter++) {
                VARIANT cv; tt_VariantInit(&cv);
                script_eval_expr(scope, st, ce, &cv, depth + 1);
                bool b = script_to_bool(cv, true);
                tt_VariantClear(&cv);
                if (!b) break;
                ScriptFlow lf;
                HRESULT hr = vbs_eval_lines(scope, st, lines, body_s, body_e, &lf, depth + 1);
                if (FAILED(hr)) return hr;
                if (lf.kind == ScriptFlow::BREAK) break;
                if (lf.kind == ScriptFlow::RETURN) {
                    if (flow) { flow->kind = ScriptFlow::RETURN; tt_VariantCopy(&flow->val, &lf.val); }
                    return S_OK;
                }
            }
            continue;
        }

        /* Select Case expr ... End Select */
        if (rest.size() > 12 && script_ieq(rest.substr(0, 12), u"select case ")) {
            VARIANT sv; tt_VariantInit(&sv);
            script_eval_expr(scope, st, rest.substr(12), &sv, depth + 1);
            int nest = 0; size_t j = li + 1;
            struct SelBr { std::u16string exprs; size_t bs; size_t be; bool is_else; };
            std::vector<SelBr> brs;
            for (; j < end_i; j++) {
                std::u16string lj = script_trim(lines[j]);
                if (lj.size() > 12 && script_ieq(lj.substr(0, 12), u"select case ")) nest++;
                else if (script_ieq(lj, u"end select")) {
                    if (nest == 0) { if (!brs.empty()) brs.back().be = j; break; }
                    nest--;
                } else if (nest == 0 && script_ieq(lj, u"case else")) {
                    if (!brs.empty()) brs.back().be = j;
                    brs.push_back({ u"", j + 1, end_i, true });
                } else if (nest == 0 && lj.size() > 5 && script_ieq(lj.substr(0, 5), u"case ")) {
                    if (!brs.empty()) brs.back().be = j;
                    brs.push_back({ script_trim(lj.substr(5)), j + 1, end_i, false });
                }
            }
            li = j;
            for (const auto &br : brs) {
                bool match = br.is_else;
                if (!match) {
                    std::vector<std::u16string> cs;
                    script_split_top(br.exprs, ',', cs, true);
                    for (const auto &ce : cs) {
                        VARIANT cv; tt_VariantInit(&cv);
                        script_eval_expr(scope, st, ce, &cv, depth + 1);
                        if (script_abstract_eq(sv, cv, true)) match = true;
                        tt_VariantClear(&cv);
                        if (match) break;
                    }
                }
                if (match) {
                    HRESULT hr = vbs_eval_lines(scope, st, lines, br.bs, br.be, flow, depth + 1);
                    tt_VariantClear(&sv);
                    if (FAILED(hr)) return hr;
                    goto vbs_sel_done;
                }
            }
            tt_VariantClear(&sv);
        vbs_sel_done:
            continue;
        }

        /* Dim / Const / ReDim */
        if ((rest.size() > 4 && script_ieq(rest.substr(0, 4), u"dim ")) ||
            (rest.size() > 6 && script_ieq(rest.substr(0, 6), u"const ")) ||
            (rest.size() > 6 && script_ieq(rest.substr(0, 6), u"redim "))) {
            bool is_const = script_ieq(rest.substr(0, 6), u"const ");
            bool is_redim = script_ieq(rest.substr(0, 6), u"redim ");
            std::u16string dstr = script_trim(rest.substr((is_const || is_redim) ? 6 : 4));
            if (is_redim && dstr.size() > 9 && script_ieq(dstr.substr(0, 9), u"preserve "))
                dstr = script_trim(dstr.substr(9));
            std::vector<std::u16string> decls;
            script_split_top(dstr, ',', decls, true);
            for (auto &d : decls) {
                auto td = script_trim(d);
                size_t eq = td.find('=');
                std::u16string lhs = script_trim(eq == std::u16string::npos ? td : td.substr(0, eq));
                size_t lp = lhs.find('(');
                std::u16string vn = script_trim(lp == std::u16string::npos ? lhs : lhs.substr(0, lp));
                VARIANT vv; tt_VariantInit(&vv);
                if (eq != std::u16string::npos) {
                    script_eval_expr(scope, st, td.substr(eq + 1), &vv, depth + 1);
                } else if (lp != std::u16string::npos && lhs.back() == ')') {
                    std::u16string bstr = script_trim(lhs.substr(lp + 1, lhs.size() - lp - 2));
                    if (!bstr.empty()) {
                        std::vector<std::u16string> dims;
                        script_split_top(bstr, ',', dims, true);
                        auto sac = lookup_fn<SAFEARRAY *(WINAPI *)(VARTYPE, UINT, SAFEARRAYBOUND *)>("oleaut32", "SafeArrayCreate");
                        if (sac && !dims.empty() && dims.size() <= 8) {
                            SAFEARRAYBOUND bnds[8] = {};
                            bool ok = true;
                            uint64_t total_elems = 1;
                            for (size_t di = 0; di < dims.size(); di++) {
                                VARIANT dv; tt_VariantInit(&dv);
                                script_eval_expr(scope, st, dims[di], &dv, depth + 1);
                                double ub = 0.0; script_to_number(dv, &ub, true);
                                tt_VariantClear(&dv);
                                if (!(ub >= -1.0 && ub <= 100000.0)) { ok = false; break; }
                                uint64_t cnt = (uint64_t)((LONG)ub + 1);
                                if (cnt > 0 && total_elems > 1000000ULL / cnt) { ok = false; break; }
                                total_elems *= cnt;
                                bnds[di].lLbound = 0;
                                bnds[di].cElements = (ULONG)cnt;
                            }
                            if (ok) {
                                SAFEARRAY *sa = sac(VT_VARIANT, (UINT)dims.size(), bnds);
                                if (sa) { vv.vt = VT_ARRAY | VT_VARIANT; vv.parray = sa; }
                            }
                        }
                    }
                }
                if (!vn.empty()) scope->set_member(vn, vv, true);
                tt_VariantClear(&vv);
            }
            continue;
        }

        /* Err.Clear */
        if (script_ieq(rest, u"err.clear")) {
            if (st) {
                pthread_mutex_lock(&st->mu);
                st->err_number = 0; st->err_source.clear(); st->err_desc.clear(); st->err_help.clear(); st->err_help_ctx = 0;
                pthread_mutex_unlock(&st->mu);
            }
            continue;
        }
        /* Err.Raise code[, src, desc, help, ctx] */
        if (rest.size() >= 10 && script_ieq(rest.substr(0, 9), u"err.raise") && (rest[9] == ' ' || rest[9] == '\t')) {
            std::vector<std::u16string> ra;
            script_split_top(script_trim(rest.substr(10)), ',', ra, true);
            HRESULT sc = E_FAIL;
            std::u16string src = u"Microsoft VBScript runtime error", desc = u"Unknown runtime error", help;
            DWORD help_ctx = 0;
            if (!ra.empty()) {
                VARIANT v0; tt_VariantInit(&v0);
                script_eval_expr(scope, st, ra[0], &v0, depth + 1);
                double dv = 0.0; script_to_number(v0, &dv, true);
                LONG code_v = script_double_to_long(dv);
                sc = (code_v > 0 && code_v <= 0xFFFF) ? (HRESULT)(0x800A0000u | (uint32_t)code_v) : (HRESULT)code_v;
                tt_VariantClear(&v0);
            }
            if (ra.size() >= 2 && !script_trim(ra[1]).empty()) {
                VARIANT v; tt_VariantInit(&v); script_eval_expr(scope, st, ra[1], &v, depth + 1);
                if (v.vt == VT_BSTR && v.bstrVal) safe_read_wstr(v.bstrVal, &src, true);
                tt_VariantClear(&v);
            }
            if (ra.size() >= 3 && !script_trim(ra[2]).empty()) {
                VARIANT v; tt_VariantInit(&v); script_eval_expr(scope, st, ra[2], &v, depth + 1);
                if (v.vt == VT_BSTR && v.bstrVal) safe_read_wstr(v.bstrVal, &desc, true);
                tt_VariantClear(&v);
            }
            if (ra.size() >= 4 && !script_trim(ra[3]).empty()) {
                VARIANT v; tt_VariantInit(&v); script_eval_expr(scope, st, ra[3], &v, depth + 1);
                if (v.vt == VT_BSTR && v.bstrVal) safe_read_wstr(v.bstrVal, &help, true);
                tt_VariantClear(&v);
            }
            if (ra.size() >= 5 && !script_trim(ra[4]).empty()) {
                VARIANT v; tt_VariantInit(&v); script_eval_expr(scope, st, ra[4], &v, depth + 1);
                double dv = 0.0; script_to_number(v, &dv, true);
                help_ctx = (DWORD)script_double_to_long(dv);
                tt_VariantClear(&v);
            }
            HRESULT hr = script_raise_error(st, sc, src, true, desc, true, help, help_ctx);
            if (FAILED(hr)) return hr;
            continue;
        }

        /* Call foo(...) or Call foo */
        if (rest.size() > 5 && script_ieq(rest.substr(0, 5), u"call ")) {
            std::u16string ce = script_trim(rest.substr(5));
            bool handled_call = false;
            if (!ce.empty() && script_is_ident_start(ce[0])) {
                size_t sp = 0;
                while (sp < ce.size() && script_is_ident_char(ce[sp])) sp++;
                if (script_trim(ce.substr(sp)).empty()) {
                    bool host_found = false;
                    std::vector<VARIANT> no_args;
                    HRESULT hr = script_invoke_host_global(st, ce.substr(0, sp), no_args, nullptr, &host_found);
                    if (host_found) { if (FAILED(hr)) return hr; handled_call = true; }
                    else {
                        VARIANT fn; tt_VariantInit(&fn);
                        if (scope->get_member(ce.substr(0, sp), &fn) ||
                            (st && [&]() { ComBox<ScriptDispatchObj> gs; pthread_mutex_lock(&st->mu); gs = st->global_scope.lock(); pthread_mutex_unlock(&st->mu); return gs && gs->ptr->get_member(ce.substr(0, sp), &fn); }())) {
                            if (fn.vt == VT_DISPATCH && fn.pdispVal) {
                                void *raw = nullptr;
                                if (SUCCEEDED(fn.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                                    hr = static_cast<ScriptDispatchObj *>(raw)->call_with_this(nullptr, {}, nullptr, nullptr);
                                    static_cast<ScriptDispatchObj *>(raw)->Release();
                                    handled_call = true;
                                }
                            }
                        }
                        tt_VariantClear(&fn);
                        if (FAILED(hr)) return hr;
                    }
                }
            }
            if (!handled_call) {
                HRESULT hr = script_eval_expr(scope, st, ce, nullptr, depth + 1);
                if (FAILED(hr)) return hr;
            }
            continue;
        }

        /* Assignment: [Set] name[()] = expr  or  [Set] obj.prop = expr  or  arr(i) = expr */
        bool is_set_stmt = false;
        std::u16string assign = rest;
        if (assign.size() > 4 && script_ieq(assign.substr(0, 4), u"set ")) {
            is_set_stmt = true;
            assign = script_trim(assign.substr(4));
        }
        size_t eq = std::u16string::npos;
        {
            int par = 0, brk = 0, brc = 0; char16_t q = 0;
            for (size_t i = 0; i < assign.size(); i++) {
                if (script_scan_step(assign, i, par, brk, brc, q, true)) continue;
                if (assign[i] == '=' && (i == 0 || (assign[i - 1] != '<' && assign[i - 1] != '>'))) { eq = i; break; }
            }
        }
        if (eq != std::u16string::npos) {
            std::u16string lhs = script_trim(assign.substr(0, eq));
            std::u16string rhs = script_trim(assign.substr(eq + 1));
            if (lhs.size() >= 2 && lhs.back() == ')') {
                size_t lp = lhs.find_last_of('(');
                if (lp != std::u16string::npos && script_trim(lhs.substr(lp + 1, lhs.size() - lp - 2)).empty())
                    lhs = script_trim(lhs.substr(0, lp));
            }
            auto is_valid_member_base = [](const std::u16string &be) -> bool {
                if (be.empty()) return false;
                int par_depth = 0; bool in_q = false;
                for (char16_t c : be) {
                    if (c == u'"') { in_q = !in_q; continue; }
                    if (in_q) continue;
                    if (c == u'(') { par_depth++; continue; }
                    if (c == u')') { if (par_depth > 0) par_depth--; else return false; continue; }
                    if (par_depth == 0 && (c == u' ' || c == u'\t' || c == u',' || c == u';')) return false;
                }
                return !in_q && par_depth == 0;
            };
            size_t dot = lhs.find_last_of(u'.');
            bool is_member_lhs = false;
            std::u16string base_expr, pnm;
            if (dot != std::u16string::npos && dot > 0 && dot + 1 < lhs.size() &&
                lhs[dot - 1] != u' ' && lhs[dot - 1] != u'\t') {
                base_expr = script_trim(lhs.substr(0, dot));
                pnm = script_trim(lhs.substr(dot + 1));
                bool valid_pnm = !pnm.empty() && script_is_ident_start(pnm[0]);
                for (char16_t c : pnm) if (!script_is_ident_char(c)) { valid_pnm = false; break; }
                is_member_lhs = valid_pnm && is_valid_member_base(base_expr);
            }
            if (is_member_lhs) {
                VARIANT base, vv; tt_VariantInit(&base); tt_VariantInit(&vv);
                HRESULT hr = script_eval_expr(scope, st, rhs, &vv, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&vv); return hr; }
                if (SUCCEEDED(script_eval_expr(scope, st, base_expr, &base, depth + 1)) &&
                    base.vt == VT_DISPATCH && base.pdispVal && probe_com_vtable(base.pdispVal, 7)) {
                    void *raw = nullptr;
                    if (SUCCEEDED(base.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                        static_cast<ScriptDispatchObj *>(raw)->Release();
                        hr = script_set_prop_val(base, pnm, vv, st, true);
                    } else {
                        IDispatchEx_ *dex = nullptr;
                        WORD pf = is_set_stmt ? DISPATCH_PROPERTYPUTREF_ : DISPATCH_PROPERTYPUT_;
                        DISPID putid = -3; DISPPARAMS dp = {};
                        dp.rgvarg = &vv; dp.cArgs = 1; dp.rgdispidNamedArgs = &putid; dp.cNamedArgs = 1;
                        EXCEPINFO ei = {};
                        if (SUCCEEDED(base.pdispVal->QueryInterface(IID_IDispatchEx_, (void **)&dex)) && dex && probe_com_vtable(dex, 9)) {
                            BSTR pn = alloc_bstr(pnm); DISPID pid = -1;
                            if (pn && SUCCEEDED(dex->GetDispID(pn, script_host_grfdex(st, 0x8u), &pid))) {
                                auto *sp = new (std::nothrow) ScriptCallerSP(st, g_script_has_caller, g_script_ext_caller);
                                hr = dex->InvokeEx(pid, 0, pf, &dp, nullptr, &ei, sp);
                                if (sp) sp->Release();
                            }
                            if (pn) tt_SysFreeString(pn);
                            dex->Release();
                        } else {
                            if (dex && probe_com_ptr(dex)) dex->Release();
                            WCHAR *wn = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(pnm.c_str()));
                            DISPID pid = -1;
                            if (SUCCEEDED(base.pdispVal->GetIDsOfNames(IID_NULL_, &wn, 1, 0, &pid)))
                                hr = base.pdispVal->Invoke(pid, IID_NULL_, 0, pf, &dp, nullptr, &ei, nullptr);
                        }
                        if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
                        if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
                        if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
                    }
                }
                tt_VariantClear(&base); tt_VariantClear(&vv);
                if (FAILED(hr)) return hr;
                continue;
            }
            /* Indexed assignment: arr(i) = rhs or prop(a, b) = rhs or obj.prop(a, b) = rhs */
            if (!lhs.empty() && lhs.back() == u')') {
                size_t open_p = std::u16string::npos;
                int pd = 0; bool iq = false;
                for (size_t k = lhs.size(); k-- > 0;) {
                    if (lhs[k] == u'"') { iq = !iq; continue; }
                    if (iq) continue;
                    if (lhs[k] == u')') pd++;
                    else if (lhs[k] == u'(') { if (--pd == 0) { open_p = k; break; } }
                }
                if (open_p != std::u16string::npos) {
                    std::u16string target = script_trim(lhs.substr(0, open_p));
                    std::u16string iarg_str = script_trim(lhs.substr(open_p + 1, lhs.size() - open_p - 2));
                    size_t tdot = target.rfind(u'.');
                    std::u16string base_e = tdot != std::u16string::npos ? script_trim(target.substr(0, tdot)) : std::u16string();
                    std::u16string prop_e = tdot != std::u16string::npos ? script_trim(target.substr(tdot + 1)) : target;
                    bool valid_p = !prop_e.empty() && script_is_ident_start(prop_e[0]);
                    for (char16_t c : prop_e) if (!script_is_ident_char(c)) { valid_p = false; break; }
                    if (valid_p && (tdot == std::u16string::npos ||
                                    (tdot > 0 && target[tdot - 1] != u' ' && target[tdot - 1] != u'\t' && is_valid_member_base(base_e)))) {
                        VARIANT vv; tt_VariantInit(&vv);
                        HRESULT hr = script_eval_expr(scope, st, rhs, &vv, depth + 1);
                        if (FAILED(hr)) { tt_VariantClear(&vv); return hr; }
                        std::vector<VARIANT> iargs;
                        if (!iarg_str.empty()) {
                            std::vector<std::u16string> ra;
                            script_split_top(iarg_str, ',', ra, true);
                            for (const auto &a : ra) {
                                VARIANT av; tt_VariantInit(&av);
                                hr = script_eval_expr(scope, st, script_trim(a), &av, depth + 1);
                                if (FAILED(hr)) {
                                    tt_VariantClear(&av); for (auto &x : iargs) tt_VariantClear(&x); tt_VariantClear(&vv); return hr;
                                }
                                iargs.push_back(av);
                            }
                        }
                        if (tdot != std::u16string::npos) {
                            VARIANT base; tt_VariantInit(&base);
                            if (SUCCEEDED(script_eval_expr(scope, st, base_e, &base, depth + 1)) &&
                                base.vt == VT_DISPATCH && base.pdispVal && probe_com_vtable(base.pdispVal, 7)) {
                                WORD pf = is_set_stmt ? DISPATCH_PROPERTYPUTREF_ : DISPATCH_PROPERTYPUT_;
                                DISPID putid = -3;
                                std::vector<VARIANT> vargs;
                                vargs.reserve(1 + iargs.size());
                                vargs.push_back(vv);
                                for (size_t k = iargs.size(); k > 0; k--) vargs.push_back(iargs[k - 1]);
                                DISPPARAMS dp = {};
                                dp.rgvarg = vargs.data(); dp.cArgs = (UINT)vargs.size();
                                dp.rgdispidNamedArgs = &putid; dp.cNamedArgs = 1;
                                EXCEPINFO ei = {};
                                IDispatchEx_ *dex = nullptr;
                                if (SUCCEEDED(base.pdispVal->QueryInterface(IID_IDispatchEx_, (void **)&dex)) && dex && probe_com_vtable(dex, 9)) {
                                    BSTR pn = alloc_bstr(prop_e); DISPID pid = -1;
                                    if (pn && SUCCEEDED(dex->GetDispID(pn, script_host_grfdex(st, 0x8u), &pid))) {
                                        auto *sp = new (std::nothrow) ScriptCallerSP(st, g_script_has_caller, g_script_ext_caller);
                                        hr = dex->InvokeEx(pid, 0, pf, &dp, nullptr, &ei, sp);
                                        if (sp) sp->Release();
                                    }
                                    if (pn) tt_SysFreeString(pn);
                                    dex->Release();
                                } else {
                                    if (dex && probe_com_ptr(dex)) dex->Release();
                                    WCHAR *wn = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(prop_e.c_str()));
                                    DISPID pid = -1;
                                    if (SUCCEEDED(base.pdispVal->GetIDsOfNames(IID_NULL_, &wn, 1, 0, &pid)))
                                        hr = base.pdispVal->Invoke(pid, IID_NULL_, 0, pf, &dp, nullptr, &ei, nullptr);
                                }
                                if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
                                if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
                                if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
                            }
                            tt_VariantClear(&base);
                        } else {
                            /* Check local (or global) SafeArray variable first */
                            ScriptDispatchObj *arr_owner = scope;
                            ComBox<ScriptDispatchObj> gs;
                            if (st && !scope->has_own_member(prop_e)) {
                                pthread_mutex_lock(&st->mu); gs = st->global_scope.lock(); pthread_mutex_unlock(&st->mu);
                                if (gs && gs->ptr != scope && gs->ptr->has_own_member(prop_e)) arr_owner = gs->ptr;
                            }
                            VARIANT arrv; tt_VariantInit(&arrv);
                            bool is_arr = arr_owner->get_member(prop_e, &arrv) && (arrv.vt & VT_ARRAY) &&
                                          !iargs.empty() && script_sa_is_variant(arrv.parray, (UINT)iargs.size());
                            if (is_arr) {
                                auto sape = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, LONG *, void *)>("oleaut32", "SafeArrayPutElement");
                                std::vector<LONG> idxs(iargs.size());
                                for (size_t k = 0; k < iargs.size(); k++) { double d = 0.0; script_to_number(iargs[k], &d, true); idxs[k] = script_double_to_long(d); }
                                if (sape) {
                                    VARIANT c; tt_VariantInit(&c); tt_VariantCopy(&c, &vv);
                                    if (SUCCEEDED(sape(arrv.parray, idxs.data(), &c)))
                                        arr_owner->set_member(prop_e, arrv, true);
                                    tt_VariantClear(&c);
                                }
                            } else {
                                bool host_put = false;
                                hr = script_put_host_global(st, prop_e, vv, is_set_stmt, &host_put, &iargs);
                            }
                            tt_VariantClear(&arrv);
                        }
                        for (auto &x : iargs) tt_VariantClear(&x);
                        tt_VariantClear(&vv);
                        if (FAILED(hr)) return hr;
                        continue;
                    }
                }
            }
            bool is_simple_ident = !lhs.empty() && script_is_ident_start(lhs[0]);
            for (char16_t c : lhs) if (!script_is_ident_char(c)) is_simple_ident = false;
            if (is_simple_ident) {
                VARIANT vv; tt_VariantInit(&vv);
                HRESULT hr = script_eval_expr(scope, st, rhs, &vv, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&vv); return hr; }
                bool in_global = false;
                ComBox<ScriptDispatchObj> gs;
                if (st && scope->kind() == u"CallFrame") {
                    pthread_mutex_lock(&st->mu); gs = st->global_scope.lock(); pthread_mutex_unlock(&st->mu);
                    if (gs && gs->ptr != scope && !scope->has_own_member(lhs) && gs->ptr->has_declared_var(lhs))
                        in_global = true;
                }
                if (in_global) {
                    gs->ptr->set_member(lhs, vv, true);
                } else if (!scope->has_declared_var(lhs)) {
                    bool host_put = false;
                    hr = script_put_host_global(st, lhs, vv, is_set_stmt, &host_put);
                    if (host_put) { tt_VariantClear(&vv); if (FAILED(hr)) return hr; continue; }
                    bool oe = false;
                    if (st) { pthread_mutex_lock(&st->mu); oe = st->option_explicit; pthread_mutex_unlock(&st->mu); }
                    if (oe) {
                        tt_VariantClear(&vv);
                        std::u16string d = u"Variable is undefined: '" + lhs + u"'";
                        hr = script_raise_error(st, (HRESULT)0x800A01F4u /* MAKE_VBSERROR(500) */,
                                                u"Microsoft VBScript runtime error", true, d, true);
                        if (FAILED(hr)) return hr;
                        continue;
                    }
                    scope->set_member(lhs, vv, true);
                } else {
                    scope->set_member(lhs, vv, true);
                }
                tt_VariantClear(&vv);
                continue;
            }
        }

        /* Bare VBScript statement call: name [arg1, arg2] or obj.method [arg1, arg2] */
        if (!rest.empty() && script_is_ident_start(rest[0])) {
            size_t sp = 0;
            while (sp < rest.size() && (script_is_ident_char(rest[sp]) || rest[sp] == '.')) sp++;
            std::u16string nm = rest.substr(0, sp);
            std::u16string argstr = script_trim(rest.substr(sp));
            /* If written as foo(a, b) with no space, rewrite via script_eval_expr */
            if (sp < rest.size() && rest[sp] == '(' && rest.back() == ')') {
                HRESULT hr = script_eval_expr(scope, st, rest, nullptr, depth + 1);
                if (FAILED(hr)) return hr;
                continue;
            }
            std::vector<VARIANT> args;
            if (!argstr.empty()) {
                std::vector<std::u16string> ra;
                script_split_top(argstr, ',', ra, true);
                for (const auto &a : ra) {
                    VARIANT av; tt_VariantInit(&av);
                    auto ta = script_trim(a);
                    if (ta.empty()) { av.vt = VT_ERROR; av.scode = (HRESULT)0x80020004; }
                    else {
                        HRESULT ehr = script_eval_expr(scope, st, ta, &av, depth + 1);
                        if (FAILED(ehr)) { tt_VariantClear(&av); for (auto &x : args) tt_VariantClear(&x); return ehr; }
                    }
                    args.push_back(av);
                }
            }
            HRESULT hr = S_OK;
            size_t mdot = nm.rfind('.');
            if (mdot != std::u16string::npos && mdot > 0 && mdot + 1 < nm.size()) {
                /* obj.Method arg1, arg2 */
                std::u16string fake = nm + u"(" + argstr + u")";
                for (auto &a : args) tt_VariantClear(&a);
                hr = script_eval_expr(scope, st, fake, nullptr, depth + 1);
                if (FAILED(hr)) return hr;
                continue;
            }
            bool handled = script_eval_vbs_builtin(scope, st, nm, args, nullptr, &hr, depth);
            if (!handled) {
                bool host_found = false;
                hr = script_invoke_host_global(st, nm, args, nullptr, &host_found);
                if (!host_found) {
                    VARIANT fn; tt_VariantInit(&fn);
                    bool got = scope->get_member(nm, &fn);
                    if (!got && st) {
                        ComBox<ScriptDispatchObj> gs;
                        pthread_mutex_lock(&st->mu); gs = st->global_scope.lock(); pthread_mutex_unlock(&st->mu);
                        if (gs && gs->ptr != scope) got = gs->ptr->get_member(nm, &fn);
                    }
                    if (got && fn.vt == VT_DISPATCH && fn.pdispVal) {
                        void *raw = nullptr;
                        if (SUCCEEDED(fn.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                            hr = static_cast<ScriptDispatchObj *>(raw)->call_with_this(nullptr, args, nullptr, nullptr);
                            static_cast<ScriptDispatchObj *>(raw)->Release();
                        }
                    }
                    tt_VariantClear(&fn);
                }
            }
            for (auto &a : args) tt_VariantClear(&a);
            if (FAILED(hr)) return hr;
        }
    }
    return S_OK;
}

static HRESULT script_eval_block_flow(ScriptDispatchObj *scope, const std::shared_ptr<ScriptRuntimeState> &st,
                                      const std::u16string &code, bool is_expr, VARIANT *out, ScriptFlow *flow, int depth)
{
    if (out) tt_VariantInit(out);
    ScriptDepthGuard dg;
    if (!dg.ok) return E_FAIL;
    if (depth > 32 || !scope) return S_OK;
    bool vbs = st && st->is_vbscript;
    if (is_expr) {
        if (!vbs) {
            std::vector<std::u16string> stmts;
            script_split_top(code, ';', stmts, false);
            if (stmts.size() > 1) {
                for (size_t i = 0; i + 1 < stmts.size(); i++) {
                    HRESULT hr = script_eval_block_flow(scope, st, stmts[i], false, nullptr, flow, depth + 1);
                    if (FAILED(hr) || (flow && flow->kind != ScriptFlow::NONE)) return hr;
                }
                return script_eval_expr(scope, st, stmts.back(), out, depth + 1);
            }
        }
        return script_eval_expr(scope, st, code, out, depth + 1);
    }

    if (vbs) {
        std::vector<std::u16string> lines;
        vbs_split_lines(code, lines);
        return vbs_eval_lines(scope, st, lines, 0, lines.size(), flow, depth + 1);
    }

    /* JScript: hoist top-level function declarations first so forward calls work */
    size_t n = code.size();
    {
        size_t hi = 0;
        int brc = 0; char16_t q = 0;
        while (hi < n) {
            char16_t c = code[hi];
            if (q) { if (c == '\\' && hi + 1 < n) { hi += 2; continue; } if (c == q) q = 0; hi++; continue; }
            if (c == '"' || c == '\'') { q = c; hi++; continue; }
            if (c == '/' && hi + 1 < n && code[hi + 1] == '/') { while (hi < n && code[hi] != '\n') hi++; continue; }
            if (c == '/' && hi + 1 < n && code[hi + 1] == '*') { hi += 2; while (hi + 1 < n && !(code[hi] == '*' && code[hi + 1] == '/')) hi++; hi = (hi + 1 < n) ? hi + 2 : n; continue; }
            if (brc == 0 && hi + 9 <= n && code.compare(hi, 8, u"function") == 0 &&
                (code[hi + 8] == ' ' || code[hi + 8] == '\t') && (hi == 0 || !script_is_ident_char(code[hi - 1]))) {
                size_t lp = code.find('(', hi + 9);
                size_t rp = (lp != std::u16string::npos) ? code.find(')', lp + 1) : std::u16string::npos;
                size_t lb = (rp != std::u16string::npos) ? code.find('{', rp + 1) : std::u16string::npos;
                std::u16string fname = (lp != std::u16string::npos) ? script_trim(code.substr(hi + 9, lp - (hi + 9))) : u"";
                bool valid_fn = !fname.empty() && script_is_ident_start(fname[0]);
                for (char16_t ch : fname) if (!script_is_ident_char(ch)) { valid_fn = false; break; }
                if (valid_fn && lb != std::u16string::npos) {
                    size_t bi = lb; std::u16string body;
                    if (js_read_balanced(code, bi, '{', '}', &body)) {
                        std::vector<std::u16string> raw_p, params;
                        script_split_top(code.substr(lp + 1, rp - lp - 1), ',', raw_p, false);
                        for (auto &p : raw_p) { auto tp = script_trim(p); if (!tp.empty()) params.push_back(std::move(tp)); }
                        auto *fn = script_make_js_obj(st, u"Function");
                        if (fn) {
                            fn->set_proc(script_trim(body), params, false, fname, false,
                                         scope->kind() == u"CallFrame" ? scope : nullptr);
                            auto *proto = script_make_js_obj(st, u"Object");
                            if (proto) {
                                VARIANT pv; tt_VariantInit(&pv); pv.vt = VT_DISPATCH; pv.pdispVal = static_cast<IDispatch *>(proto);
                                fn->set_member(u"prototype", pv, false, false, false, {}, false);
                                VARIANT fv0; tt_VariantInit(&fv0); fv0.vt = VT_DISPATCH; fv0.pdispVal = static_cast<IDispatch *>(fn);
                                proto->set_member(u"constructor", fv0, false, false, false, {}, false);
                                proto->Release();
                            }
                            VARIANT fv; tt_VariantInit(&fv); fv.vt = VT_DISPATCH; fv.pdispVal = static_cast<IDispatch *>(fn);
                            scope->set_member(fname, fv, true, true, false, std::move(params));
                            fn->Release();
                        }
                        hi = bi;
                        continue;
                    }
                }
            }
            if (c == '{') brc++; else if (c == '}' && brc > 0) brc--;
            hi++;
        }
    }

    size_t i = 0;
    while (i < n) {
        if (flow && flow->kind != ScriptFlow::NONE) return S_OK;
        js_skip_ws_comments(code, i);
        if (i >= n) break;

        /* Compound block { ... } */
        if (code[i] == '{') {
            std::u16string blk;
            if (js_read_balanced(code, i, '{', '}', &blk)) {
                HRESULT hr = script_eval_block_flow(scope, st, blk, false, out, flow, depth + 1);
                if (FAILED(hr)) return hr;
                continue;
            }
            break;
        }

        auto match_kw = [&](const char16_t *kw, size_t len) {
            return i + len <= n && code.compare(i, len, kw, len) == 0 && (i + len == n || !script_is_ident_char(code[i + len]));
        };

        /* Function declaration (already hoisted — skip over) */
        if (match_kw(u"function", 8)) {
            size_t save = i;
            i += 8;
            js_skip_ws_comments(code, i);
            if (i < n && script_is_ident_start(code[i])) {
                while (i < n && script_is_ident_char(code[i])) i++;
                std::u16string ph, bh;
                if (js_read_balanced(code, i, '(', ')', &ph) && js_read_balanced(code, i, '{', '}', &bh))
                    continue;
            }
            i = save;
        }

        /* if (cond) stmt [else stmt] */
        if (match_kw(u"if", 2)) {
            i += 2;
            std::u16string cond_s;
            if (js_read_balanced(code, i, '(', ')', &cond_s)) {
                std::u16string then_s = js_read_stmt(code, i);
                std::u16string else_s;
                size_t save = i;
                js_skip_ws_comments(code, i);
                if (match_kw(u"else", 4)) { i += 4; else_s = js_read_stmt(code, i); }
                else i = save;
                VARIANT cv; tt_VariantInit(&cv);
                HRESULT hr = script_eval_expr(scope, st, cond_s, &cv, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&cv); return hr; }
                bool take = script_to_bool(cv, false);
                tt_VariantClear(&cv);
                const std::u16string &br = take ? then_s : else_s;
                if (!br.empty()) {
                    hr = script_eval_block_flow(scope, st, br, false, out, flow, depth + 1);
                    if (FAILED(hr)) return hr;
                }
                continue;
            }
        }

        /* while (cond) stmt */
        if (match_kw(u"while", 5)) {
            i += 5;
            std::u16string cond_s;
            if (js_read_balanced(code, i, '(', ')', &cond_s)) {
                std::u16string body_s = js_read_stmt(code, i);
                for (int iter = 0; iter < 100000; iter++) {
                    VARIANT cv; tt_VariantInit(&cv);
                    HRESULT hr = script_eval_expr(scope, st, cond_s, &cv, depth + 1);
                    if (FAILED(hr)) { tt_VariantClear(&cv); return hr; }
                    bool b = script_to_bool(cv, false);
                    tt_VariantClear(&cv);
                    if (!b) break;
                    ScriptFlow lf;
                    hr = script_eval_block_flow(scope, st, body_s, false, nullptr, &lf, depth + 1);
                    if (FAILED(hr)) return hr;
                    if (lf.kind == ScriptFlow::BREAK) break;
                    if (lf.kind == ScriptFlow::RETURN || lf.kind == ScriptFlow::THROW) {
                        if (flow) { flow->kind = lf.kind; tt_VariantCopy(&flow->val, &lf.val); flow->throw_hr = lf.throw_hr; }
                        return S_OK;
                    }
                }
                continue;
            }
        }

        /* do stmt while (cond) */
        if (match_kw(u"do", 2)) {
            i += 2;
            std::u16string body_s = js_read_stmt(code, i);
            js_skip_ws_comments(code, i);
            std::u16string cond_s;
            if (match_kw(u"while", 5)) { i += 5; js_read_balanced(code, i, '(', ')', &cond_s); }
            for (int iter = 0; iter < 100000; iter++) {
                ScriptFlow lf;
                HRESULT hr = script_eval_block_flow(scope, st, body_s, false, nullptr, &lf, depth + 1);
                if (FAILED(hr)) return hr;
                if (lf.kind == ScriptFlow::BREAK) break;
                if (lf.kind == ScriptFlow::RETURN || lf.kind == ScriptFlow::THROW) {
                    if (flow) { flow->kind = lf.kind; tt_VariantCopy(&flow->val, &lf.val); flow->throw_hr = lf.throw_hr; }
                    return S_OK;
                }
                VARIANT cv; tt_VariantInit(&cv);
                hr = script_eval_expr(scope, st, cond_s, &cv, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&cv); return hr; }
                bool b = script_to_bool(cv, false);
                tt_VariantClear(&cv);
                if (!b) break;
            }
            continue;
        }

        /* for (init; cond; step) stmt  OR  for ([var] k in obj) stmt */
        if (match_kw(u"for", 3)) {
            i += 3;
            std::u16string hdr;
            if (js_read_balanced(code, i, '(', ')', &hdr)) {
                std::u16string body_s = js_read_stmt(code, i);
                std::vector<std::u16string> hparts;
                script_split_top(hdr, ';', hparts, false);
                if (hparts.size() == 3) {
                    if (!script_trim(hparts[0]).empty()) {
                        HRESULT hr = script_eval_block_flow(scope, st, hparts[0], false, nullptr, flow, depth + 1);
                        if (FAILED(hr)) return hr;
                    }
                    std::u16string cond_s = script_trim(hparts[1]);
                    std::u16string step_s = script_trim(hparts[2]);
                    for (int iter = 0; iter < 100000; iter++) {
                        if (!cond_s.empty()) {
                            VARIANT cv; tt_VariantInit(&cv);
                            HRESULT hr = script_eval_expr(scope, st, cond_s, &cv, depth + 1);
                            if (FAILED(hr)) { tt_VariantClear(&cv); return hr; }
                            bool b = script_to_bool(cv, false);
                            tt_VariantClear(&cv);
                            if (!b) break;
                        }
                        ScriptFlow lf;
                        HRESULT hr = script_eval_block_flow(scope, st, body_s, false, nullptr, &lf, depth + 1);
                        if (FAILED(hr)) return hr;
                        if (lf.kind == ScriptFlow::BREAK) break;
                        if (lf.kind == ScriptFlow::RETURN || lf.kind == ScriptFlow::THROW) {
                            if (flow) { flow->kind = lf.kind; tt_VariantCopy(&flow->val, &lf.val); flow->throw_hr = lf.throw_hr; }
                            return S_OK;
                        }
                        if (!step_s.empty()) script_eval_expr(scope, st, step_s, nullptr, depth + 1);
                    }
                } else {
                    /* for ([var] k in obj) */
                    size_t in_p = std::u16string::npos;
                    {
                        int pp = 0, pb = 0, pc = 0; char16_t pq = 0;
                        for (size_t k = 0; k < hdr.size(); k++) {
                            if (script_scan_step(hdr, k, pp, pb, pc, pq, false)) continue;
                            if (script_is_kw_at(hdr, k, u"in", 2, false)) { in_p = k; break; }
                        }
                    }
                    if (in_p != std::u16string::npos) {
                        std::u16string lhs = script_trim(hdr.substr(0, in_p));
                        if (lhs.size() > 4 && lhs.compare(0, 4, u"var ") == 0) lhs = script_trim(lhs.substr(4));
                        VARIANT obj; tt_VariantInit(&obj);
                        script_eval_expr(scope, st, hdr.substr(in_p + 2), &obj, depth + 1);
                        std::vector<std::u16string> keys;
                        if (obj.vt == VT_DISPATCH && obj.pdispVal) {
                            void *raw = nullptr;
                            if (SUCCEEDED(obj.pdispVal->QueryInterface(IID_TT_ScriptDispatchInternal_, &raw)) && raw) {
                                auto *sd = static_cast<ScriptDispatchObj *>(raw);
                                keys = sd->list_enumerable_keys();
                                sd->Release();
                            }
                        }
                        tt_VariantClear(&obj);
                        for (const auto &k : keys) {
                            VARIANT kv; tt_VariantInit(&kv); kv.vt = VT_BSTR; kv.bstrVal = alloc_bstr(k);
                            scope->set_member(lhs, kv, true);
                            tt_VariantClear(&kv);
                            ScriptFlow lf;
                            HRESULT hr = script_eval_block_flow(scope, st, body_s, false, nullptr, &lf, depth + 1);
                            if (FAILED(hr)) return hr;
                            if (lf.kind == ScriptFlow::BREAK) break;
                            if (lf.kind == ScriptFlow::RETURN || lf.kind == ScriptFlow::THROW) {
                                if (flow) { flow->kind = lf.kind; tt_VariantCopy(&flow->val, &lf.val); flow->throw_hr = lf.throw_hr; }
                                return S_OK;
                            }
                        }
                    }
                }
                continue;
            }
        }

        /* try { ... } [catch (e) { ... }] [finally { ... }] */
        if (match_kw(u"try", 3)) {
            i += 3;
            std::u16string try_blk, catch_var, catch_blk, fin_blk;
            bool has_catch = false, has_fin = false;
            if (js_read_balanced(code, i, '{', '}', &try_blk)) {
                size_t save = i;
                js_skip_ws_comments(code, i);
                if (match_kw(u"catch", 5)) {
                    i += 5;
                    js_read_balanced(code, i, '(', ')', &catch_var);
                    catch_var = script_trim(catch_var);
                    has_catch = js_read_balanced(code, i, '{', '}', &catch_blk);
                } else i = save;
                save = i;
                js_skip_ws_comments(code, i);
                if (match_kw(u"finally", 7)) {
                    i += 7;
                    has_fin = js_read_balanced(code, i, '{', '}', &fin_blk);
                } else i = save;

                ScriptFlow tf;
                HRESULT hr = script_eval_block_flow(scope, st, try_blk, false, nullptr, &tf, depth + 1);
                if (has_catch && (FAILED(hr) || tf.kind == ScriptFlow::THROW)) {
                    if (!catch_var.empty()) {
                        if (tf.kind == ScriptFlow::THROW) {
                            scope->set_member(catch_var, tf.val, true);
                        } else {
                            auto *eo = script_make_js_obj(st, u"Error");
                            if (eo) {
                                VARIANT nv; tt_VariantInit(&nv); nv.vt = VT_I4; nv.lVal = (LONG)hr;
                                eo->set_member(u"number", nv, false, false, false, {}, false);
                                VARIANT mv; tt_VariantInit(&mv); mv.vt = VT_BSTR; mv.bstrVal = alloc_bstr(script_hresult_err_name(hr));
                                eo->set_member(u"name", mv, false, false, false, {}, false);
                                tt_VariantClear(&mv);
                                VARIANT dsv; tt_VariantInit(&dsv); dsv.vt = VT_BSTR; dsv.bstrVal = alloc_bstr(u"");
                                eo->set_member(u"message", dsv, false, false, false, {}, false);
                                eo->set_member(u"description", dsv, false, false, false, {}, false);
                                tt_VariantClear(&dsv);
                                VARIANT ev; tt_VariantInit(&ev); ev.vt = VT_DISPATCH; ev.pdispVal = static_cast<IDispatch *>(eo);
                                scope->set_member(catch_var, ev, true);
                                eo->Release();
                            }
                        }
                    }
                    tf.reset();
                    hr = script_eval_block_flow(scope, st, catch_blk, false, nullptr, &tf, depth + 1);
                }
                if (has_fin) {
                    ScriptFlow ff;
                    HRESULT fhr = script_eval_block_flow(scope, st, fin_blk, false, nullptr, &ff, depth + 1);
                    if (FAILED(fhr)) return fhr;
                    if (ff.kind != ScriptFlow::NONE) {
                        if (flow) { flow->kind = ff.kind; tt_VariantCopy(&flow->val, &ff.val); flow->throw_hr = ff.throw_hr; }
                        return S_OK;
                    }
                }
                if (FAILED(hr)) return hr;
                if (tf.kind != ScriptFlow::NONE) {
                    if (flow) { flow->kind = tf.kind; tt_VariantCopy(&flow->val, &tf.val); flow->throw_hr = tf.throw_hr; }
                    return S_OK;
                }
                continue;
            }
        }

        /* switch (expr) { ... } */
        if (match_kw(u"switch", 6)) {
            i += 6;
            std::u16string expr_s, blk;
            if (js_read_balanced(code, i, '(', ')', &expr_s) && js_read_balanced(code, i, '{', '}', &blk)) {
                VARIANT sv; tt_VariantInit(&sv);
                script_eval_expr(scope, st, expr_s, &sv, depth + 1);
                /* Simple case/default scanner */
                struct SwCase { bool is_def; std::u16string val_expr; std::u16string body; };
                std::vector<SwCase> cases;
                size_t si = 0, sn = blk.size();
                while (si < sn) {
                    js_skip_ws_comments(blk, si);
                    if (si >= sn) break;
                    bool is_c = (si + 4 <= sn && blk.compare(si, 4, u"case") == 0 && (si + 4 == sn || !script_is_ident_char(blk[si + 4])));
                    bool is_d = (!is_c && si + 7 <= sn && blk.compare(si, 7, u"default") == 0 && (si + 7 == sn || !script_is_ident_char(blk[si + 7])));
                    if (!is_c && !is_d) { si++; continue; }
                    si += is_c ? 4 : 7;
                    size_t col = blk.find(':', si);
                    if (col == std::u16string::npos) break;
                    std::u16string ve = is_c ? script_trim(blk.substr(si, col - si)) : u"";
                    si = col + 1;
                    size_t bstart = si;
                    int bp = 0, bb = 0, bc = 0; char16_t bq = 0;
                    while (si < sn) {
                        if (bp == 0 && bb == 0 && bc == 0 && !bq) {
                            if ((si + 4 <= sn && blk.compare(si, 4, u"case") == 0 && (si == bstart || !script_is_ident_char(blk[si - 1])) && (si + 4 == sn || !script_is_ident_char(blk[si + 4]))) ||
                                (si + 7 <= sn && blk.compare(si, 7, u"default") == 0 && (si == bstart || !script_is_ident_char(blk[si - 1])) && (si + 7 == sn || !script_is_ident_char(blk[si + 7]))))
                                break;
                        }
                        script_scan_step(blk, si, bp, bb, bc, bq, false);
                        si++;
                    }
                    cases.push_back({ is_d, ve, blk.substr(bstart, si - bstart) });
                }
                size_t match_idx = cases.size(), def_idx = cases.size();
                for (size_t ci = 0; ci < cases.size(); ci++) {
                    if (cases[ci].is_def) { def_idx = ci; continue; }
                    VARIANT cv; tt_VariantInit(&cv);
                    script_eval_expr(scope, st, cases[ci].val_expr, &cv, depth + 1);
                    bool eq = script_strict_eq(sv, cv);
                    tt_VariantClear(&cv);
                    if (eq) { match_idx = ci; break; }
                }
                tt_VariantClear(&sv);
                if (match_idx == cases.size()) match_idx = def_idx;
                for (size_t ci = match_idx; ci < cases.size(); ci++) {
                    ScriptFlow lf;
                    HRESULT hr = script_eval_block_flow(scope, st, cases[ci].body, false, nullptr, &lf, depth + 1);
                    if (FAILED(hr)) return hr;
                    if (lf.kind == ScriptFlow::BREAK) break;
                    if (lf.kind != ScriptFlow::NONE) {
                        if (flow) { flow->kind = lf.kind; tt_VariantCopy(&flow->val, &lf.val); flow->throw_hr = lf.throw_hr; }
                        return S_OK;
                    }
                }
                continue;
            }
        }

        /* Read simple statement up to top-level ';' or '\n' */
        std::u16string stmt = js_read_stmt(code, i);
        if (stmt.empty()) continue;

        if (stmt == u"break") { if (flow) flow->kind = ScriptFlow::BREAK; return S_OK; }
        if (stmt == u"continue") { if (flow) flow->kind = ScriptFlow::CONTINUE; return S_OK; }
        if (stmt == u"return" || (stmt.size() > 7 && stmt.compare(0, 7, u"return ") == 0)) {
            VARIANT rv; tt_VariantInit(&rv);
            if (stmt.size() > 7) {
                HRESULT hr = script_eval_expr(scope, st, stmt.substr(7), &rv, depth + 1);
                if (FAILED(hr)) { tt_VariantClear(&rv); return hr; }
            }
            if (flow) { flow->kind = ScriptFlow::RETURN; tt_VariantClear(&flow->val); flow->val = rv; }
            else { if (out) { tt_VariantClear(out); *out = rv; } else tt_VariantClear(&rv); }
            return S_OK;
        }
        if (stmt.size() > 6 && stmt.compare(0, 6, u"throw ") == 0) {
            VARIANT tv; tt_VariantInit(&tv);
            script_eval_expr(scope, st, stmt.substr(6), &tv, depth + 1);
            if (flow) { flow->kind = ScriptFlow::THROW; tt_VariantClear(&flow->val); flow->val = tv; flow->throw_hr = E_FAIL; return S_OK; }
            tt_VariantClear(&tv);
            return script_raise_error(st, E_FAIL, u"Microsoft JScript runtime error", true, u"Exception thrown and not caught", true);
        }
        if (stmt.size() > 4 && stmt.compare(0, 4, u"var ") == 0) {
            std::vector<std::u16string> decls;
            script_split_top(stmt.substr(4), ',', decls, false);
            for (const auto &d : decls) {
                auto td = script_trim(d);
                size_t eq = td.find('=');
                std::u16string vn = script_trim(eq == std::u16string::npos ? td : td.substr(0, eq));
                VARIANT vv; tt_VariantInit(&vv);
                if (eq != std::u16string::npos) {
                    HRESULT hr = script_eval_expr(scope, st, td.substr(eq + 1), &vv, depth + 1);
                    if (FAILED(hr)) { tt_VariantClear(&vv); return hr; }
                }
                if (!vn.empty()) {
                    bool is_fn = false, is_nat = false;
                    std::vector<std::u16string> fparams;
                    script_extract_fn_meta(vv, &is_fn, &is_nat, &fparams);
                    if (eq != std::u16string::npos || !scope->has_own_member(vn))
                        scope->set_member(vn, vv, !is_nat, is_fn && !is_nat, false, std::move(fparams));
                }
                tt_VariantClear(&vv);
            }
            continue;
        }
        if (out) tt_VariantClear(out);
        HRESULT hr = script_eval_expr(scope, st, stmt, out, depth + 1);
        if (FAILED(hr)) return hr;
    }
    return S_OK;
}

static HRESULT script_eval_block(ScriptDispatchObj *scope, const std::shared_ptr<ScriptRuntimeState> &st,
                                 const std::u16string &code, bool is_expr, VARIANT *out, int depth)
{
    ScriptFlow flow;
    HRESULT hr = script_eval_block_flow(scope, st, code, is_expr, out, &flow, depth);
    if (SUCCEEDED(hr) && flow.kind == ScriptFlow::RETURN && out) {
        tt_VariantClear(out);
        tt_VariantCopy(out, &flow.val);
    } else if (SUCCEEDED(hr) && flow.kind == ScriptFlow::THROW) {
        return script_raise_error(st, flow.throw_hr ? flow.throw_hr : E_FAIL,
                                  u"Microsoft JScript runtime error", true,
                                  u"Exception thrown and not caught", true);
    }
    return hr;
}

class ActiveScriptEngineObj final : public IActiveScript_ {
    class ParseTearOff final : public IActiveScriptParse_ {
        ActiveScriptEngineObj *p_;
    public:
        explicit ParseTearOff(ActiveScriptEngineObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI InitNew() override { return p_->do_init_new(); }
        HRESULT WINAPI AddScriptlet(const WCHAR *defName, const WCHAR *code, const WCHAR *, const WCHAR *,
                                    const WCHAR *, const WCHAR *, DWORD_PTR, ULONG, DWORD, BSTR *pbstrName, EXCEPINFO *) override
        {
            std::u16string c, dn;
            if (!safe_read_wstr(code, &c, true) || !safe_read_wstr(defName, &dn, true)) return E_INVALIDARG;
            if (pbstrName) {
                if (!tt_mem_writable(pbstrName, sizeof(BSTR))) return E_POINTER;
                BSTR b = alloc_bstr(dn.empty() ? u"scriptlet" : dn);
                if (!b) return E_OUTOFMEMORY;
                *pbstrName = b;
            }
            return S_OK;
        }
        HRESULT WINAPI ParseScriptText(const WCHAR *code, const WCHAR *, IUnknown *, const WCHAR *,
                                       DWORD_PTR, ULONG, DWORD flags, VARIANT *pvarResult, EXCEPINFO *) override
        {
            return p_->do_parse_text(code, flags, pvarResult);
        }
    };

    class ParseProcTearOff final : public IActiveScriptParseProcedure2_ {
        ActiveScriptEngineObj *p_;
    public:
        explicit ParseProcTearOff(ActiveScriptEngineObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI ParseProcedureText(const WCHAR *code, const WCHAR *formalParams, const WCHAR *, const WCHAR *,
                                          IUnknown *, const WCHAR *, DWORD_PTR, ULONG, DWORD flags, IDispatch **ppdisp) override
        {
            if (!ppdisp || !tt_mem_writable(ppdisp, sizeof(void *))) return E_POINTER;
            *ppdisp = nullptr;
            std::u16string c, fp;
            if (!safe_read_wstr(code, &c, true)) return E_INVALIDARG;
            if (!safe_read_wstr(formalParams, &fp, true)) return E_INVALIDARG;
            if (p_->rt_->is_vbscript && !c.empty() && (c[0] == 0xFEFF || c[0] == 0xFFFE)) {
                return script_raise_error(p_->rt_, (HRESULT)0x800A0408u /* MAKE_VBSERROR(1032) */,
                                          u"Microsoft VBScript compilation error", true,
                                          u"Invalid character", true);
            }
            std::vector<std::u16string> params;
            if (!fp.empty()) {
                std::vector<std::u16string> raw;
                script_split_top(fp, ',', raw);
                for (auto &x : raw) { auto tx = script_trim(x); if (!tx.empty()) params.push_back(std::move(tx)); }
            }
            auto *proc = new (std::nothrow) ScriptDispatchObj(p_->rt_, u"Function");
            if (!proc) return E_OUTOFMEMORY;
            proc->set_proc(c, std::move(params), (flags & 0x20u /* SCRIPTPROC_ISEXPRESSION */) != 0);
            *ppdisp = static_cast<IDispatch *>(proc);
            return S_OK;
        }
    };

    class SafetyTearOff final : public IObjectSafety_ {
        ActiveScriptEngineObj *p_;
    public:
        explicit SafetyTearOff(ActiveScriptEngineObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *supp, DWORD *en) override
        {
            const GUID *p = tt_refiid_ptr(riid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
            if (!supp || !en || !tt_mem_writable(supp, sizeof(DWORD)) || !tt_mem_writable(en, sizeof(DWORD)))
                return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            *supp = 0x3; /* INTERFACESAFE_FOR_UNTRUSTED_CALLER | INTERFACESAFE_FOR_UNTRUSTED_DATA */
            *en = p_->safety_opts_;
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD mask, DWORD en) override
        {
            const GUID *p = tt_refiid_ptr(riid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
            if (mask & ~0xFu) return E_FAIL;
            pthread_mutex_lock(&p_->mu_);
            p_->safety_opts_ = (p_->safety_opts_ & ~mask) | (en & mask);
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
    };

    class PropTearOff final : public IActiveScriptProperty_ {
        ActiveScriptEngineObj *p_;
    public:
        explicit PropTearOff(ActiveScriptEngineObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetProperty(DWORD dwProperty, VARIANT *, VARIANT *pvarValue) override
        {
            if (!pvarValue || !tt_mem_writable(pvarValue, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(pvarValue);
            if (dwProperty == 0 /* SCRIPTPROP_NAME */) {
                BSTR b = alloc_bstr(p_->lang_name_);
                if (!b) return E_OUTOFMEMORY;
                pvarValue->vt = VT_BSTR;
                pvarValue->bstrVal = b;
                return S_OK;
            }
            if (dwProperty == 1 /* MAJORVERSION */) { pvarValue->vt = VT_I4; pvarValue->lVal = 5; return S_OK; }
            if (dwProperty == 2 /* MINORVERSION */) { pvarValue->vt = VT_I4; pvarValue->lVal = 8; return S_OK; }
            if (dwProperty == 0x00004000u /* SCRIPTPROP_INVOKEVERSIONING */) {
                pvarValue->vt = VT_I4;
                pvarValue->lVal = (LONG)__atomic_load_n(&p_->rt_->invoke_version, __ATOMIC_ACQUIRE);
                return S_OK;
            }
            return E_NOTIMPL;
        }
        HRESULT WINAPI SetProperty(DWORD dwProperty, VARIANT *, VARIANT *pvarValue) override
        {
            if (dwProperty == 0x00004000u /* SCRIPTPROP_INVOKEVERSIONING */) {
                if (!pvarValue || !tt_mem_readable(pvarValue, sizeof(VARIANT))) return E_INVALIDARG;
                uint32_t ver = 0;
                switch (pvarValue->vt) {
                case VT_I4:  if (pvarValue->lVal < 0 || pvarValue->lVal > 15) return E_INVALIDARG; ver = (uint32_t)pvarValue->lVal; break;
                case VT_UI4: if (pvarValue->ulVal > 15) return E_INVALIDARG; ver = (uint32_t)pvarValue->ulVal; break;
                case VT_I2:  if (pvarValue->iVal < 0 || pvarValue->iVal > 15) return E_INVALIDARG; ver = (uint32_t)pvarValue->iVal; break;
                case VT_UI2: if (pvarValue->uiVal > 15) return E_INVALIDARG; ver = (uint32_t)pvarValue->uiVal; break;
                case VT_INT: if (pvarValue->intVal < 0 || pvarValue->intVal > 15) return E_INVALIDARG; ver = (uint32_t)pvarValue->intVal; break;
                case VT_UINT:if (pvarValue->uintVal > 15) return E_INVALIDARG; ver = (uint32_t)pvarValue->uintVal; break;
                default: return E_INVALIDARG;
                }
                __atomic_store_n(&p_->rt_->invoke_version, ver, __ATOMIC_RELEASE);
                return S_OK;
            }
            return S_OK;
        }
    };

    class GcTearOff final : public IActiveScriptGC_ {
        ActiveScriptEngineObj *p_;
    public:
        explicit GcTearOff(ActiveScriptEngineObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI CollectGarbage(LONG) override { return S_OK; }
    };

    class VariantChangeTypeTearOff final : public IVariantChangeType_ {
        ActiveScriptEngineObj *p_;
    public:
        explicit VariantChangeTypeTearOff(ActiveScriptEngineObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI ChangeType(VARIANT *pvarDst, VARIANT *pvarSrc, LCID lcid, VARTYPE vtNew) override
        {
            if (!pvarDst || !pvarSrc || !tt_mem_writable(pvarDst, sizeof(VARIANT)) ||
                !tt_mem_readable(pvarSrc, sizeof(VARIANT)))
                return E_INVALIDARG;
            ScriptDepthGuard dg;
            if (!dg.ok) return E_FAIL;
            VARTYPE dst_base = (VARTYPE)(pvarDst->vt & 0x0FFFu);
            if ((pvarDst->vt & 0x8000u) || dst_base > 0x25u)
                return (HRESULT)0x80020008 /* DISP_E_BADVARTYPE */;
            VARIANT src;
            tt_VariantInit(&src);
            HRESULT hr = tt_VariantCopy(&src, pvarSrc);
            if (hr < 0) return hr;
            VARIANT res;
            tt_VariantInit(&res);
            bool handled = false;
            auto invoke_js_method = [&](IDispatch *disp, const WCHAR *mname, VARIANT *out) -> bool {
                if (!disp || !probe_com_vtable(disp, 7)) return false;
                WCHAR *wn = const_cast<WCHAR *>(mname);
                DISPID mid = -1;
                if (FAILED(disp->GetIDsOfNames(IID_NULL_, &wn, 1, lcid, &mid))) return false;
                DISPPARAMS dp0 = {};
                VARIANT fn;
                tt_VariantInit(&fn);
                if (FAILED(disp->Invoke(mid, IID_NULL_, lcid, DISPATCH_METHOD_ | DISPATCH_PROPERTYGET_, &dp0, &fn, nullptr, nullptr))) {
                    tt_VariantClear(&fn);
                    return false;
                }
                if (fn.vt == VT_DISPATCH && fn.pdispVal && probe_com_vtable(fn.pdispVal, 7)) {
                    tt_VariantInit(out);
                    HRESULT ihr = fn.pdispVal->Invoke(0, IID_NULL_, lcid, DISPATCH_METHOD_, &dp0, out, nullptr, nullptr);
                    tt_VariantClear(&fn);
                    if (SUCCEEDED(ihr) && out->vt != VT_DISPATCH && out->vt != VT_UNKNOWN)
                        return true;
                    tt_VariantClear(out);
                    return false;
                }
                if (fn.vt != VT_EMPTY && fn.vt != VT_DISPATCH && fn.vt != VT_UNKNOWN) {
                    *out = fn;
                    return true;
                }
                tt_VariantClear(&fn);
                return false;
            };
            if (vtNew == VT_NULL) {
                if (src.vt == VT_NULL) { res.vt = VT_NULL; handled = true; hr = S_OK; }
                else { handled = true; hr = E_NOTIMPL; }
            } else if (vtNew == VT_EMPTY) {
                if (src.vt == VT_EMPTY) { res.vt = VT_EMPTY; handled = true; hr = S_OK; }
                else { handled = true; hr = E_NOTIMPL; }
            } else if (vtNew == VT_UNKNOWN || vtNew == VT_DISPATCH) {
                if (src.vt == vtNew) { hr = tt_VariantCopy(&res, &src); handled = true; }
                else { handled = true; hr = E_NOTIMPL; }
            } else if (src.vt == VT_DISPATCH || src.vt == VT_UNKNOWN) {
                if (vtNew == VT_BOOL) {
                    res.vt = VT_BOOL;
                    res.boolVal = src.punkVal ? VARIANT_TRUE : VARIANT_FALSE;
                    handled = true; hr = S_OK;
                } else {
                    IDispatch *disp = nullptr;
                    if (src.vt == VT_DISPATCH && src.pdispVal && probe_com_ptr(src.pdispVal)) {
                        disp = src.pdispVal;
                        disp->AddRef();
                    } else if (src.vt == VT_UNKNOWN && src.punkVal && probe_com_ptr(src.punkVal)) {
                        (void)src.punkVal->QueryInterface(IID_IDispatch_, (void **)&disp);
                        if (disp && !probe_com_ptr(disp)) disp = nullptr;
                    }
                    if (disp) {
                        VARIANT prim;
                        tt_VariantInit(&prim);
                        const WCHAR *first = (vtNew == VT_BSTR) ? (const WCHAR *)u"toString" : (const WCHAR *)u"valueOf";
                        const WCHAR *second = (vtNew == VT_BSTR) ? (const WCHAR *)u"valueOf" : (const WCHAR *)u"toString";
                        bool ok = invoke_js_method(disp, first, &prim) || invoke_js_method(disp, second, &prim);
                        if (!ok && probe_com_vtable(disp, 7)) {
                            DISPPARAMS dp = {};
                            tt_VariantInit(&prim);
                            ok = SUCCEEDED(disp->Invoke(0, IID_NULL_, lcid, DISPATCH_PROPERTYGET_, &dp, &prim, nullptr, nullptr));
                        }
                        disp->Release();
                        if (ok) {
                            tt_VariantClear(&src);
                            src = prim;
                        } else {
                            tt_VariantClear(&prim);
                        }
                    }
                }
            }
            if (!handled) {
                if (vtNew == VT_BSTR) {
                    if (src.vt == VT_EMPTY) { res.vt = VT_BSTR; res.bstrVal = alloc_bstr(u"undefined"); hr = res.bstrVal ? S_OK : E_OUTOFMEMORY; handled = true; }
                    else if (src.vt == VT_NULL) { res.vt = VT_BSTR; res.bstrVal = alloc_bstr(u"null"); hr = res.bstrVal ? S_OK : E_OUTOFMEMORY; handled = true; }
                    else if (src.vt == VT_BOOL) { res.vt = VT_BSTR; res.bstrVal = alloc_bstr(src.boolVal ? u"true" : u"false"); hr = res.bstrVal ? S_OK : E_OUTOFMEMORY; handled = true; }
                    else if (src.vt == VT_BSTR) {
                        res.vt = VT_BSTR;
                        if (!src.bstrVal) {
                            res.bstrVal = tt_SysAllocStringLen(nullptr, 0);
                            hr = res.bstrVal ? S_OK : E_OUTOFMEMORY;
                        } else if (!tt_mem_readable(reinterpret_cast<const uint8_t *>(src.bstrVal) - 4, 4)) {
                            hr = E_INVALIDARG;
                        } else {
                            UINT len = tt_SysStringLen(src.bstrVal);
                            size_t bytes = 0;
                            if (len > kMaxGuestStr || !tt::checked_mul((size_t)len, sizeof(WCHAR), &bytes) ||
                                (bytes && !tt_mem_readable(src.bstrVal, bytes))) {
                                hr = E_INVALIDARG;
                            } else {
                                res.bstrVal = tt_SysAllocStringLen(src.bstrVal, len);
                                hr = res.bstrVal ? S_OK : E_OUTOFMEMORY;
                            }
                        }
                        handled = true;
                    }
                } else if (vtNew == VT_BOOL && (src.vt == VT_EMPTY || src.vt == VT_NULL)) {
                    res.vt = VT_BOOL; res.boolVal = VARIANT_FALSE; hr = S_OK; handled = true;
                } else if (src.vt == VT_BOOL && (vtNew == VT_I2 || vtNew == VT_I4 || vtNew == VT_UI2 || vtNew == VT_UI4 || vtNew == VT_R4 || vtNew == VT_R8)) {
                    int iv = src.boolVal ? 1 : 0;
                    res.vt = vtNew;
                    if (vtNew == VT_I2) res.iVal = (SHORT)iv;
                    else if (vtNew == VT_UI2) res.uiVal = (USHORT)iv;
                    else if (vtNew == VT_I4) res.lVal = iv;
                    else if (vtNew == VT_UI4) res.ulVal = (ULONG)iv;
                    else if (vtNew == VT_R4) res.fltVal = (float)iv;
                    else res.dblVal = (double)iv;
                    hr = S_OK; handled = true;
                } else if (src.vt == VT_NULL && (vtNew == VT_I2 || vtNew == VT_I4 || vtNew == VT_UI2 || vtNew == VT_UI4 || vtNew == VT_R4 || vtNew == VT_R8)) {
                    res.vt = vtNew;
                    if (vtNew == VT_R8) res.dblVal = 0.0;
                    else if (vtNew == VT_R4) res.fltVal = 0.0f;
                    else res.lVal = 0;
                    hr = S_OK; handled = true;
                } else if (src.vt == VT_I4 && (vtNew == VT_I2 || vtNew == VT_UI2)) {
                    res.vt = vtNew;
                    if (vtNew == VT_I2) res.iVal = (SHORT)(src.lVal & 0xFFFF);
                    else res.uiVal = (USHORT)(src.lVal & 0xFFFF);
                    hr = S_OK; handled = true;
                }
            }
            if (!handled) {
                auto vct = lookup_fn<HRESULT (WINAPI *)(VARIANT *, const VARIANT *, LCID, USHORT, VARTYPE)>(
                    "oleaut32", "VariantChangeTypeEx");
                if (vct) hr = vct(&res, &src, lcid, 0, vtNew);
                else hr = tt_VariantCopy(&res, &src);
            }
            tt_VariantClear(&src);
            if (SUCCEEDED(hr)) {
                tt_VariantClear(pvarDst);
                *pvarDst = res;
            } else {
                tt_VariantClear(&res);
            }
            return hr;
        }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string lang_name_;
    std::shared_ptr<ScriptRuntimeState> rt_;
    ComBox<ScriptDispatchObj> global_disp_;
    LONG state_ = 0; /* SCRIPTSTATE_UNINITIALIZED */
    bool init_new_called_ = false;
    DWORD safety_opts_ = 0;
    ParseTearOff parse_{ this };
    ParseProcTearOff parse_proc_{ this };
    SafetyTearOff safety_{ this };
    PropTearOff prop_{ this };
    GcTearOff gc_{ this };
    VariantChangeTypeTearOff vct_{ this };

    void clear_runtime_protos()
    {
        if (!rt_) return;
        ComBox<ScriptDispatchObj> p[10];
        std::vector<ComBox<ScriptDispatchObj>> sp;
        pthread_mutex_lock(&rt_->mu);
        p[0].swap(rt_->obj_proto); p[1].swap(rt_->arr_proto); p[2].swap(rt_->fn_proto);
        p[3].swap(rt_->str_proto); p[4].swap(rt_->num_proto); p[5].swap(rt_->bool_proto);
        p[6].swap(rt_->err_proto); p[7].swap(rt_->date_proto); p[8].swap(rt_->regexp_proto);
        p[9].swap(rt_->enum_proto);
        sp.swap(rt_->sub_protos);
        pthread_mutex_unlock(&rt_->mu);
        for (int i = 0; i < 10; i++) {
            if (p[i]) p[i]->ptr->clear_props();
        }
        for (auto &s : sp) {
            if (s) s->ptr->clear_props();
        }
    }

    ComBox<ScriptDispatchObj> build_global_builtins()
    {
        auto *gd = new (std::nothrow) ScriptDispatchObj(rt_, u"Global");
        if (!gd) return {};
        ComBox<ScriptDispatchObj> next = adopt_com(gd);
        auto add_fn = [&](ScriptDispatchObj *dst, const std::u16string &nm, int bid, ScriptDispatchObj *fn_proto = nullptr, int arity = 0) {
            auto *f = new (std::nothrow) ScriptDispatchObj(rt_, u"Function");
            if (!f) return;
            f->set_builtin(bid, arity, nm);
            if (fn_proto) f->set_proto(fn_proto);
            VARIANT v; tt_VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = static_cast<IDispatch *>(f);
            dst->set_member(nm, v, false, false, false, {}, false);
            f->Release();
        };
        auto add_num = [&](ScriptDispatchObj *dst, const std::u16string &nm, double val) {
            VARIANT v; script_set_number(&v, val, false, true);
            dst->set_member(nm, v, false, false, false, {}, false);
        };
        if (rt_->is_vbscript) {
            auto *err_obj = new (std::nothrow) ScriptDispatchObj(rt_, u"VbsErr");
            if (err_obj) {
                add_fn(err_obj, u"Clear", JSB_VBS_ERR_CLEAR);
                add_fn(err_obj, u"Raise", JSB_VBS_ERR_RAISE);
                VARIANT ev; tt_VariantInit(&ev); ev.vt = VT_DISPATCH; ev.pdispVal = static_cast<IDispatch *>(err_obj);
                gd->set_member(u"Err", ev, false, false, false, {}, false);
                err_obj->Release();
            }
            return next;
        }

        /* Core JScript prototypes */
        auto *obj_proto = new (std::nothrow) ScriptDispatchObj(rt_, u"Object");
        auto *fn_proto  = new (std::nothrow) ScriptDispatchObj(rt_, u"Function");
        auto *arr_proto = new (std::nothrow) ScriptDispatchObj(rt_, u"Array");
        auto *str_proto = new (std::nothrow) ScriptDispatchObj(rt_, u"String");
        auto *num_proto = new (std::nothrow) ScriptDispatchObj(rt_, u"Number");
        auto *bool_proto = new (std::nothrow) ScriptDispatchObj(rt_, u"Boolean");
        auto *err_proto = new (std::nothrow) ScriptDispatchObj(rt_, u"Error");
        auto *date_proto = new (std::nothrow) ScriptDispatchObj(rt_, u"Date");
        auto *re_proto = new (std::nothrow) ScriptDispatchObj(rt_, u"RegExp");
        auto *enum_proto = new (std::nothrow) ScriptDispatchObj(rt_, u"Enumerator");
        if (!obj_proto || !fn_proto || !arr_proto || !str_proto || !num_proto ||
            !bool_proto || !err_proto || !date_proto || !re_proto || !enum_proto) {
            if (obj_proto) obj_proto->Release();
            if (fn_proto) fn_proto->Release();
            if (arr_proto) arr_proto->Release();
            if (str_proto) str_proto->Release();
            if (num_proto) num_proto->Release();
            if (bool_proto) bool_proto->Release();
            if (err_proto) err_proto->Release();
            if (date_proto) date_proto->Release();
            if (re_proto) re_proto->Release();
            if (enum_proto) enum_proto->Release();
            return {};
        }
        fn_proto->set_proto(obj_proto);
        arr_proto->set_proto(obj_proto);
        str_proto->set_proto(obj_proto);
        num_proto->set_proto(obj_proto);
        bool_proto->set_proto(obj_proto);
        err_proto->set_proto(obj_proto);
        date_proto->set_proto(obj_proto);
        re_proto->set_proto(obj_proto);
        enum_proto->set_proto(obj_proto);

        /* Object.prototype methods */
        add_fn(obj_proto, u"toString", JSB_OBJ_TOSTRING, fn_proto, 0);
        add_fn(obj_proto, u"valueOf", JSB_OBJ_VALUEOF, fn_proto, 0);
        add_fn(obj_proto, u"toLocaleString", JSB_OBJ_TOLOCALESTR, fn_proto, 0);
        add_fn(obj_proto, u"hasOwnProperty", JSB_OBJ_HASOWNPROP, fn_proto, 1);
        add_fn(obj_proto, u"isPrototypeOf", JSB_OBJ_ISPROTOOF, fn_proto, 1);
        add_fn(obj_proto, u"propertyIsEnumerable", JSB_OBJ_PROPISENUM, fn_proto, 1);

        /* Function.prototype methods */
        add_fn(fn_proto, u"call", JSB_FN_CALL, fn_proto, 1);
        add_fn(fn_proto, u"apply", JSB_FN_APPLY, fn_proto, 2);
        add_fn(fn_proto, u"toString", JSB_FN_TOSTRING, fn_proto, 0);
        { VARIANT zv; tt_VariantInit(&zv); zv.vt = VT_I4; zv.lVal = 0; fn_proto->set_member(u"length", zv, false, false, false, {}, false); }

        /* Array.prototype methods */
        add_fn(arr_proto, u"push", JSB_ARR_PUSH, fn_proto, 1);
        add_fn(arr_proto, u"pop", JSB_ARR_POP, fn_proto, 0);
        add_fn(arr_proto, u"shift", JSB_ARR_SHIFT, fn_proto, 0);
        add_fn(arr_proto, u"unshift", JSB_ARR_UNSHIFT, fn_proto, 1);
        add_fn(arr_proto, u"join", JSB_ARR_JOIN, fn_proto, 1);
        add_fn(arr_proto, u"toString", JSB_ARR_TOSTRING, fn_proto, 0);
        add_fn(arr_proto, u"toLocaleString", JSB_ARR_TOSTRING, fn_proto, 0);
        add_fn(arr_proto, u"slice", JSB_ARR_SLICE, fn_proto, 2);
        add_fn(arr_proto, u"splice", JSB_ARR_SPLICE, fn_proto, 2);
        add_fn(arr_proto, u"concat", JSB_ARR_CONCAT, fn_proto, 1);
        add_fn(arr_proto, u"reverse", JSB_ARR_REVERSE, fn_proto, 0);
        add_fn(arr_proto, u"sort", JSB_ARR_SORT, fn_proto, 1);
        add_fn(arr_proto, u"indexOf", JSB_ARR_INDEXOF, fn_proto, 1);
        add_fn(arr_proto, u"lastIndexOf", JSB_ARR_LASTINDEXOF, fn_proto, 1);
        script_arr_set_len(arr_proto, 0);

        /* String.prototype methods */
        { VARIANT zv; tt_VariantInit(&zv); zv.vt = VT_I4; zv.lVal = 0; str_proto->set_member(u"length", zv, false, false, false, {}, false); }
        add_fn(str_proto, u"charAt", JSB_STR_CHARAT, fn_proto, 1);
        add_fn(str_proto, u"charCodeAt", JSB_STR_CHARCODEAT, fn_proto, 1);
        add_fn(str_proto, u"indexOf", JSB_STR_INDEXOF, fn_proto, 2);
        add_fn(str_proto, u"lastIndexOf", JSB_STR_LASTINDEXOF, fn_proto, 2);
        add_fn(str_proto, u"substring", JSB_STR_SUBSTRING, fn_proto, 2);
        add_fn(str_proto, u"substr", JSB_STR_SUBSTR, fn_proto, 2);
        add_fn(str_proto, u"slice", JSB_STR_SLICE, fn_proto, 2);
        add_fn(str_proto, u"split", JSB_STR_SPLIT, fn_proto, 2);
        add_fn(str_proto, u"toLowerCase", JSB_STR_TOLOWER, fn_proto, 0);
        add_fn(str_proto, u"toLocaleLowerCase", JSB_STR_TOLOWER, fn_proto, 0);
        add_fn(str_proto, u"toUpperCase", JSB_STR_TOUPPER, fn_proto, 0);
        add_fn(str_proto, u"toLocaleUpperCase", JSB_STR_TOUPPER, fn_proto, 0);
        add_fn(str_proto, u"trim", JSB_STR_TRIM, fn_proto, 0);
        add_fn(str_proto, u"concat", JSB_STR_CONCAT, fn_proto, 1);
        add_fn(str_proto, u"replace", JSB_STR_REPLACE, fn_proto, 2);
        add_fn(str_proto, u"localeCompare", JSB_STR_LOCALECOMPARE, fn_proto, 1);
        add_fn(str_proto, u"toString", JSB_STR_TOSTRING, fn_proto, 0);
        add_fn(str_proto, u"valueOf", JSB_STR_VALUEOF, fn_proto, 0);
        add_fn(str_proto, u"match", JSB_STR_MATCH, fn_proto, 1);
        add_fn(str_proto, u"search", JSB_STR_SEARCH, fn_proto, 1);
        add_fn(str_proto, u"anchor", JSB_STR_HTML, fn_proto, 1);
        add_fn(str_proto, u"big", JSB_STR_HTML, fn_proto, 0);
        add_fn(str_proto, u"blink", JSB_STR_HTML, fn_proto, 0);
        add_fn(str_proto, u"bold", JSB_STR_HTML, fn_proto, 0);
        add_fn(str_proto, u"fixed", JSB_STR_HTML, fn_proto, 0);
        add_fn(str_proto, u"fontcolor", JSB_STR_HTML, fn_proto, 1);
        add_fn(str_proto, u"fontsize", JSB_STR_HTML, fn_proto, 1);
        add_fn(str_proto, u"italics", JSB_STR_HTML, fn_proto, 0);
        add_fn(str_proto, u"link", JSB_STR_HTML, fn_proto, 1);
        add_fn(str_proto, u"small", JSB_STR_HTML, fn_proto, 0);
        add_fn(str_proto, u"strike", JSB_STR_HTML, fn_proto, 0);
        add_fn(str_proto, u"sub", JSB_STR_HTML, fn_proto, 0);
        add_fn(str_proto, u"sup", JSB_STR_HTML, fn_proto, 0);

        /* Number / Boolean / Error / Date / RegExp / Enumerator prototypes */
        add_fn(num_proto, u"toString", JSB_NUM_TOSTRING, fn_proto, 1);
        add_fn(num_proto, u"valueOf", JSB_NUM_VALUEOF, fn_proto, 0);
        add_fn(num_proto, u"toFixed", JSB_NUM_TOFIXED, fn_proto, 1);
        add_fn(num_proto, u"toExponential", JSB_NUM_TOEXPONENTIAL, fn_proto, 1);
        add_fn(num_proto, u"toPrecision", JSB_NUM_TOPRECISION, fn_proto, 1);
        add_fn(num_proto, u"toLocaleString", JSB_NUM_TOLOCALESTR, fn_proto, 0);
        add_fn(bool_proto, u"toString", JSB_BOOL_TOSTRING, fn_proto, 0);
        add_fn(bool_proto, u"valueOf", JSB_BOOL_VALUEOF, fn_proto, 0);
        add_fn(err_proto, u"toString", JSB_ERR_TOSTRING, fn_proto, 0);
        {
            VARIANT es; tt_VariantInit(&es); es.vt = VT_BSTR; es.bstrVal = alloc_bstr(u"Error");
            err_proto->set_member(u"name", es, false, false, false, {}, false);
            tt_VariantClear(&es);
            es.vt = VT_BSTR; es.bstrVal = alloc_bstr(u"");
            err_proto->set_member(u"message", es, false, false, false, {}, false);
            err_proto->set_member(u"description", es, false, false, false, {}, false);
            tt_VariantClear(&es);
        }
        add_fn(date_proto, u"getTime", JSB_DATE_GETTIME, fn_proto, 0);
        add_fn(date_proto, u"valueOf", JSB_DATE_VALUEOF, fn_proto, 0);
        add_fn(date_proto, u"toString", JSB_DATE_TOSTRING, fn_proto, 0);
        add_fn(date_proto, u"toUTCString", JSB_DATE_TOUTCSTRING, fn_proto, 0);
        add_fn(date_proto, u"toGMTString", JSB_DATE_TOUTCSTRING, fn_proto, 0);
        add_fn(date_proto, u"toDateString", JSB_DATE_TODATESTRING, fn_proto, 0);
        add_fn(date_proto, u"toTimeString", JSB_DATE_TOTIMESTRING, fn_proto, 0);
        add_fn(date_proto, u"toLocaleString", JSB_DATE_TOLOCALESTR, fn_proto, 0);
        add_fn(date_proto, u"toLocaleDateString", JSB_DATE_TOLOCALEDATESTR, fn_proto, 0);
        add_fn(date_proto, u"toLocaleTimeString", JSB_DATE_TOLOCALETIMESTR, fn_proto, 0);
        add_fn(date_proto, u"getFullYear", JSB_DATE_GETFULLYEAR, fn_proto, 0);
        add_fn(date_proto, u"getUTCFullYear", JSB_DATE_GETUTCFULLYEAR, fn_proto, 0);
        add_fn(date_proto, u"getYear", JSB_DATE_GETYEAR, fn_proto, 0);
        add_fn(date_proto, u"getMonth", JSB_DATE_GETMONTH, fn_proto, 0);
        add_fn(date_proto, u"getUTCMonth", JSB_DATE_GETUTCMONTH, fn_proto, 0);
        add_fn(date_proto, u"getDate", JSB_DATE_GETDATE, fn_proto, 0);
        add_fn(date_proto, u"getUTCDate", JSB_DATE_GETUTCDATE, fn_proto, 0);
        add_fn(date_proto, u"getDay", JSB_DATE_GETDAY, fn_proto, 0);
        add_fn(date_proto, u"getUTCDay", JSB_DATE_GETUTCDAY, fn_proto, 0);
        add_fn(date_proto, u"getHours", JSB_DATE_GETHOURS, fn_proto, 0);
        add_fn(date_proto, u"getUTCHours", JSB_DATE_GETUTCHOURS, fn_proto, 0);
        add_fn(date_proto, u"getMinutes", JSB_DATE_GETMINUTES, fn_proto, 0);
        add_fn(date_proto, u"getUTCMinutes", JSB_DATE_GETUTCMINUTES, fn_proto, 0);
        add_fn(date_proto, u"getSeconds", JSB_DATE_GETSECONDS, fn_proto, 0);
        add_fn(date_proto, u"getUTCSeconds", JSB_DATE_GETUTCSECONDS, fn_proto, 0);
        add_fn(date_proto, u"getMilliseconds", JSB_DATE_GETMS, fn_proto, 0);
        add_fn(date_proto, u"getUTCMilliseconds", JSB_DATE_GETUTCMS, fn_proto, 0);
        add_fn(date_proto, u"getTimezoneOffset", JSB_DATE_GETTZOFFSET, fn_proto, 0);
        add_fn(date_proto, u"setTime", JSB_DATE_SETTIME, fn_proto, 1);
        add_fn(date_proto, u"setMilliseconds", JSB_DATE_SETMS, fn_proto, 1);
        add_fn(date_proto, u"setUTCMilliseconds", JSB_DATE_SETUTCMS, fn_proto, 1);
        add_fn(date_proto, u"setSeconds", JSB_DATE_SETSEC, fn_proto, 2);
        add_fn(date_proto, u"setUTCSeconds", JSB_DATE_SETUTCSEC, fn_proto, 2);
        add_fn(date_proto, u"setMinutes", JSB_DATE_SETMIN, fn_proto, 3);
        add_fn(date_proto, u"setUTCMinutes", JSB_DATE_SETUTCMIN, fn_proto, 3);
        add_fn(date_proto, u"setHours", JSB_DATE_SETHOURS, fn_proto, 4);
        add_fn(date_proto, u"setUTCHours", JSB_DATE_SETUTCHOURS, fn_proto, 4);
        add_fn(date_proto, u"setDate", JSB_DATE_SETDATE, fn_proto, 1);
        add_fn(date_proto, u"setUTCDate", JSB_DATE_SETUTCDATE, fn_proto, 1);
        add_fn(date_proto, u"setMonth", JSB_DATE_SETMONTH, fn_proto, 2);
        add_fn(date_proto, u"setUTCMonth", JSB_DATE_SETUTCMONTH, fn_proto, 2);
        add_fn(date_proto, u"setFullYear", JSB_DATE_SETFULLYEAR, fn_proto, 3);
        add_fn(date_proto, u"setUTCFullYear", JSB_DATE_SETUTCFULLYEAR, fn_proto, 3);
        add_fn(date_proto, u"setYear", JSB_DATE_SETYEAR, fn_proto, 1);
        add_fn(re_proto, u"exec", JSB_RE_EXEC, fn_proto, 1);
        add_fn(re_proto, u"test", JSB_RE_TEST, fn_proto, 1);
        add_fn(re_proto, u"toString", JSB_RE_TOSTRING, fn_proto, 0);
        {
            VARIANT sv; tt_VariantInit(&sv); sv.vt = VT_BSTR; sv.bstrVal = alloc_bstr(u"");
            re_proto->set_member(u"source", sv, false, false, false, {}, false);
            tt_VariantClear(&sv);
            VARIANT fv; tt_VariantInit(&fv); fv.vt = VT_BOOL; fv.boolVal = VARIANT_FALSE;
            re_proto->set_member(u"global", fv, false, false, false, {}, false);
            re_proto->set_member(u"ignoreCase", fv, false, false, false, {}, false);
            re_proto->set_member(u"multiline", fv, false, false, false, {}, false);
            VARIANT iv; tt_VariantInit(&iv); iv.vt = VT_I4; iv.lVal = 0;
            re_proto->set_member(u"lastIndex", iv, false, false, false, {}, false);
        }
        add_fn(enum_proto, u"atEnd", JSB_ENUM_ATEND, fn_proto, 0);
        add_fn(enum_proto, u"item", JSB_ENUM_ITEM, fn_proto, 0);
        add_fn(enum_proto, u"moveNext", JSB_ENUM_MOVENEXT, fn_proto, 0);
        add_fn(enum_proto, u"moveFirst", JSB_ENUM_MOVEFIRST, fn_proto, 0);

        auto bind_ctor = [&](const std::u16string &nm, int bid, ScriptDispatchObj *proto, int arity = 1) -> ScriptDispatchObj * {
            auto *c = new (std::nothrow) ScriptDispatchObj(rt_, u"Function");
            if (!c) return nullptr;
            c->set_builtin(bid, arity, nm);
            c->set_proto(fn_proto);
            VARIANT pv; tt_VariantInit(&pv); pv.vt = VT_DISPATCH; pv.pdispVal = static_cast<IDispatch *>(proto);
            c->set_member(u"prototype", pv, false, false, false, {}, false);
            VARIANT cv; tt_VariantInit(&cv); cv.vt = VT_DISPATCH; cv.pdispVal = static_cast<IDispatch *>(c);
            proto->set_member(u"constructor", cv, false, false, false, {}, false);
            gd->set_member(nm, cv, false, false, false, {}, false);
            return c;
        };

        if (auto *c = bind_ctor(u"Object", JSB_OBJ_CTOR, obj_proto, 1)) c->Release();
        if (auto *c = bind_ctor(u"Function", JSB_FN_CTOR, fn_proto, 1)) c->Release();
        if (auto *c = bind_ctor(u"Array", JSB_ARR_CTOR, arr_proto, 1)) c->Release();
        if (auto *c = bind_ctor(u"String", JSB_STR_CTOR, str_proto, 1)) {
            add_fn(c, u"fromCharCode", JSB_STR_FROMCHARCODE, fn_proto, 1);
            c->Release();
        }
        if (auto *c = bind_ctor(u"Number", JSB_NUM_CTOR, num_proto, 1)) {
            add_num(c, u"MAX_VALUE", 1.7976931348623157e+308);
            add_num(c, u"MIN_VALUE", 5e-324);
            add_num(c, u"NaN", NAN);
            add_num(c, u"POSITIVE_INFINITY", INFINITY);
            add_num(c, u"NEGATIVE_INFINITY", -INFINITY);
            c->Release();
        }
        if (auto *c = bind_ctor(u"Boolean", JSB_BOOL_CTOR, bool_proto, 1)) c->Release();
        if (auto *c = bind_ctor(u"Error", JSB_ERR_CTOR, err_proto, 1)) c->Release();
        std::vector<ComBox<ScriptDispatchObj>> new_subs;
        auto bind_sub_err = [&](const std::u16string &nm) {
            auto *sp = new (std::nothrow) ScriptDispatchObj(rt_, u"Error");
            if (!sp) return;
            sp->set_proto(err_proto);
            VARIANT nv; tt_VariantInit(&nv); nv.vt = VT_BSTR; nv.bstrVal = alloc_bstr(nm);
            sp->set_member(u"name", nv, false, false, false, {}, false);
            tt_VariantClear(&nv);
            if (auto *c = bind_ctor(nm, JSB_ERR_CTOR, sp, 1)) c->Release();
            new_subs.push_back(adopt_com(sp));
        };
        bind_sub_err(u"TypeError");
        bind_sub_err(u"RangeError");
        bind_sub_err(u"SyntaxError");
        bind_sub_err(u"ReferenceError");
        bind_sub_err(u"URIError");
        bind_sub_err(u"EvalError");
        bind_sub_err(u"RegExpError");
        if (auto *c = bind_ctor(u"Date", JSB_DATE_CTOR, date_proto, 7)) {
            add_fn(c, u"UTC", JSB_DATE_UTC, fn_proto, 7);
            add_fn(c, u"parse", JSB_DATE_PARSE, fn_proto, 1);
            c->Release();
        }
        if (auto *c = bind_ctor(u"RegExp", JSB_OBJ_CTOR, re_proto, 2)) c->Release();
        if (auto *c = bind_ctor(u"Enumerator", JSB_ENUM_CTOR, enum_proto, 1)) c->Release();

        /* Math object */
        if (auto *math_obj = new (std::nothrow) ScriptDispatchObj(rt_, u"Math")) {
            math_obj->set_proto(obj_proto);
            add_fn(math_obj, u"max", JSB_MATH_MAX, fn_proto, 2);
            add_fn(math_obj, u"min", JSB_MATH_MIN, fn_proto, 2);
            add_fn(math_obj, u"abs", JSB_MATH_ABS, fn_proto, 1);
            add_fn(math_obj, u"floor", JSB_MATH_FLOOR, fn_proto, 1);
            add_fn(math_obj, u"ceil", JSB_MATH_CEIL, fn_proto, 1);
            add_fn(math_obj, u"round", JSB_MATH_ROUND, fn_proto, 1);
            add_fn(math_obj, u"pow", JSB_MATH_POW, fn_proto, 2);
            add_fn(math_obj, u"sqrt", JSB_MATH_SQRT, fn_proto, 1);
            add_fn(math_obj, u"sin", JSB_MATH_SIN, fn_proto, 1);
            add_fn(math_obj, u"cos", JSB_MATH_COS, fn_proto, 1);
            add_fn(math_obj, u"tan", JSB_MATH_TAN, fn_proto, 1);
            add_fn(math_obj, u"asin", JSB_MATH_ASIN, fn_proto, 1);
            add_fn(math_obj, u"acos", JSB_MATH_ACOS, fn_proto, 1);
            add_fn(math_obj, u"atan", JSB_MATH_ATAN, fn_proto, 1);
            add_fn(math_obj, u"atan2", JSB_MATH_ATAN2, fn_proto, 2);
            add_fn(math_obj, u"exp", JSB_MATH_EXP, fn_proto, 1);
            add_fn(math_obj, u"log", JSB_MATH_LOG, fn_proto, 1);
            add_fn(math_obj, u"random", JSB_MATH_RANDOM, fn_proto, 0);
            add_num(math_obj, u"PI", 3.14159265358979323846);
            add_num(math_obj, u"E", 2.71828182845904523536);
            add_num(math_obj, u"LN2", 0.69314718055994530942);
            add_num(math_obj, u"LN10", 2.30258509299404568402);
            add_num(math_obj, u"LOG2E", 1.44269504088896340736);
            add_num(math_obj, u"LOG10E", 0.43429448190325182765);
            add_num(math_obj, u"SQRT2", 1.41421356237309504880);
            add_num(math_obj, u"SQRT1_2", 0.70710678118654752440);
            VARIANT mv; tt_VariantInit(&mv); mv.vt = VT_DISPATCH; mv.pdispVal = static_cast<IDispatch *>(math_obj);
            gd->set_member(u"Math", mv, false, false, false, {}, false);
            math_obj->Release();
        }

        /* Global functions */
        add_fn(gd, u"isNaN", JSB_ISNAN, fn_proto, 1);
        add_fn(gd, u"isFinite", JSB_ISFINITE, fn_proto, 1);
        add_fn(gd, u"parseInt", JSB_PARSEINT, fn_proto, 2);
        add_fn(gd, u"parseFloat", JSB_PARSEFLOAT, fn_proto, 1);
        add_fn(gd, u"eval", JSB_EVAL, fn_proto, 1);
        add_fn(gd, u"encodeURI", JSB_ENCODEURI, fn_proto, 1);
        add_fn(gd, u"decodeURI", JSB_DECODEURI, fn_proto, 1);
        add_fn(gd, u"encodeURIComponent", JSB_ENCODEURICOMP, fn_proto, 1);
        add_fn(gd, u"decodeURIComponent", JSB_DECODEURICOMP, fn_proto, 1);
        add_fn(gd, u"escape", JSB_ESCAPE, fn_proto, 1);
        add_fn(gd, u"unescape", JSB_UNESCAPE, fn_proto, 1);
        add_fn(gd, u"ScriptEngine", JSB_SCRIPTENGINE, fn_proto, 0);
        add_fn(gd, u"ScriptEngineMajorVersion", JSB_SCRIPTENGINE_MAJOR, fn_proto, 0);
        add_fn(gd, u"ScriptEngineMinorVersion", JSB_SCRIPTENGINE_MINOR, fn_proto, 0);
        add_fn(gd, u"ScriptEngineBuildVersion", JSB_SCRIPTENGINE_BUILD, fn_proto, 0);

        /* Save prototypes on runtime state (transferring local refs via adopt_com) */
        ComBox<ScriptDispatchObj> old_p[10];
        std::vector<ComBox<ScriptDispatchObj>> old_subs;
        pthread_mutex_lock(&rt_->mu);
        old_p[0].swap(rt_->obj_proto); rt_->obj_proto = adopt_com(obj_proto);
        old_p[1].swap(rt_->arr_proto); rt_->arr_proto = adopt_com(arr_proto);
        old_p[2].swap(rt_->fn_proto);  rt_->fn_proto  = adopt_com(fn_proto);
        old_p[3].swap(rt_->str_proto); rt_->str_proto = adopt_com(str_proto);
        old_p[4].swap(rt_->num_proto); rt_->num_proto = adopt_com(num_proto);
        old_p[5].swap(rt_->bool_proto); rt_->bool_proto = adopt_com(bool_proto);
        old_p[6].swap(rt_->err_proto); rt_->err_proto = adopt_com(err_proto);
        old_p[7].swap(rt_->date_proto); rt_->date_proto = adopt_com(date_proto);
        old_p[8].swap(rt_->regexp_proto); rt_->regexp_proto = adopt_com(re_proto);
        old_p[9].swap(rt_->enum_proto); rt_->enum_proto = adopt_com(enum_proto);
        old_subs.swap(rt_->sub_protos); rt_->sub_protos = std::move(new_subs);
        pthread_mutex_unlock(&rt_->mu);
        for (int i = 0; i < 10; i++) if (old_p[i]) old_p[i]->ptr->clear_props();
        for (auto &s : old_subs) if (s) s->ptr->clear_props();
        return next;
    }

    void init_global_builtins()
    {
        ComBox<ScriptDispatchObj> next = build_global_builtins();
        if (!next) return;
        ComBox<ScriptDispatchObj> old;
        pthread_mutex_lock(&mu_);
        pthread_mutex_lock(&rt_->mu);
        old.swap(global_disp_);
        global_disp_ = next;
        rt_->global_scope = next;
        pthread_mutex_unlock(&rt_->mu);
        pthread_mutex_unlock(&mu_);
    }

    ~ActiveScriptEngineObj()
    {
        ComBox<IActiveScriptSite_> old_site;
        std::vector<ScriptNamedItem> old_items;
        if (rt_) {
            pthread_mutex_lock(&rt_->mu);
            rt_->closed = true;
            rt_->vct = nullptr;
            rt_->vct_refs = nullptr;
            old_site.swap(rt_->site);
            old_items.swap(rt_->named_items);
            pthread_mutex_unlock(&rt_->mu);
        }
        for (auto &it : old_items) {
            if (it.code_disp) it.code_disp->ptr->clear_props();
        }
        old_items.clear();
        old_site.reset();
        clear_runtime_protos();
        ComBox<ScriptDispatchObj> gd;
        gd.swap(global_disp_);
        if (gd) gd->ptr->clear_tree();
        pthread_mutex_destroy(&mu_);
    }

    HRESULT do_init_new()
    {
        ComBox<IActiveScriptSite_> notify;
        LONG new_state = 0;
        pthread_mutex_lock(&mu_);
        if (state_ == 4 /* CLOSED */) { pthread_mutex_unlock(&mu_); return E_UNEXPECTED_; }
        init_new_called_ = true;
        if (state_ == 0) {
            pthread_mutex_lock(&rt_->mu);
            notify = rt_->site;
            pthread_mutex_unlock(&rt_->mu);
            if (notify) {
                state_ = 5; /* SCRIPTSTATE_INITIALIZED */
                new_state = state_;
            }
        }
        pthread_mutex_unlock(&mu_);
        if (notify && new_state == 5) notify->ptr->OnStateChange(new_state);
        return S_OK;
    }

    HRESULT do_parse_text(const WCHAR *code, DWORD flags, VARIANT *pvarResult)
    {
        std::u16string c;
        if (!safe_read_wstr(code, &c, false)) return E_INVALIDARG;
        if (pvarResult) {
            if (!tt_mem_writable(pvarResult, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(pvarResult);
        }
        ComBox<IActiveScriptSite_> site_ref;
        ComBox<ScriptDispatchObj> gd;
        pthread_mutex_lock(&mu_);
        if (state_ == 4 /* CLOSED */) { pthread_mutex_unlock(&mu_); return E_UNEXPECTED_; }
        gd = global_disp_;
        pthread_mutex_unlock(&mu_);
        pthread_mutex_lock(&rt_->mu);
        site_ref = rt_->site;
        pthread_mutex_unlock(&rt_->mu);

        AddRef();
        ScriptDepthGuard dg;
        HRESULT hr = S_OK;
        if (gd && dg.ok) {
            ScriptEnterGuard eg(site_ref ? site_ref->ptr : nullptr);
            ScriptCallerGuard caller_guard(false, nullptr);
            ScriptVbsErrorScope vbs_err_scope(rt_, true);
            hr = script_eval_block(gd->ptr, rt_, c, (flags & 0x20u /* SCRIPTTEXT_ISEXPRESSION */) != 0,
                                   pvarResult, 0);
        } else if (!dg.ok) {
            hr = E_FAIL;
        }
        Release();
        return hr;
    }

public:
    explicit ActiveScriptEngineObj(const char *lang) : lang_name_(ascii_to_u16(lang))
    {
        rt_ = std::make_shared<ScriptRuntimeState>();
        rt_->is_vbscript = script_ieq(lang_name_, u"VBScript");
        rt_->vct = &vct_;
        rt_->vct_refs = &refs_;
        init_global_builtins();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_IActiveScript_) {
            AddRef();
            *out = static_cast<IActiveScript_ *>(this);
            return S_OK;
        }
        if (*p == IID_IActiveScriptParse_) {
            AddRef();
            *out = static_cast<IActiveScriptParse_ *>(&parse_);
            return S_OK;
        }
        if (*p == IID_IActiveScriptParseProc_ || *p == IID_IActiveScriptParseProc2_) {
            AddRef();
            *out = static_cast<IActiveScriptParseProcedure2_ *>(&parse_proc_);
            return S_OK;
        }
        if (*p == IID_IObjectSafety_) {
            AddRef();
            *out = static_cast<IObjectSafety_ *>(&safety_);
            return S_OK;
        }
        if (*p == IID_IActiveScriptProperty_) {
            AddRef();
            *out = static_cast<IActiveScriptProperty_ *>(&prop_);
            return S_OK;
        }
        if (*p == IID_IActiveScriptGC_) {
            AddRef();
            *out = static_cast<IActiveScriptGC_ *>(&gc_);
            return S_OK;
        }
        if (*p == IID_IVariantChangeType_) {
            AddRef();
            *out = static_cast<IVariantChangeType_ *>(&vct_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI SetScriptSite(IActiveScriptSite_ *pass) override
    {
        if (!probe_com_ptr(pass)) return E_POINTER;
        pass->AddRef();
        ComBox<IActiveScriptSite_> box = adopt_com(pass);
        LONG notify_state = -1;
        bool rejected = false;
        ComBox<ScriptDispatchObj> next_gd;
        ComBox<ScriptDispatchObj> old_gd;
        for (;;) {
            bool need_reopen_gd = false;
            pthread_mutex_lock(&mu_);
            pthread_mutex_lock(&rt_->mu);
            if (rt_->site) {
                rejected = true;
            } else if (state_ == 4 /* CLOSED */ && !next_gd) {
                need_reopen_gd = true;
            } else {
                if (state_ == 4 /* CLOSED */) {
                    old_gd.swap(global_disp_);
                    global_disp_ = next_gd;
                    rt_->global_scope = next_gd;
                    rt_->closed = false;
                    rt_->option_explicit = false;
                    state_ = 0;
                }
                rt_->site = box;
                if (init_new_called_ && state_ == 0) {
                    state_ = 5; /* SCRIPTSTATE_INITIALIZED */
                    notify_state = state_;
                }
            }
            pthread_mutex_unlock(&rt_->mu);
            pthread_mutex_unlock(&mu_);
            if (!need_reopen_gd) break;
            next_gd = build_global_builtins();
            if (!next_gd) return E_OUTOFMEMORY;
        }
        old_gd.reset();
        next_gd.reset();
        if (rejected) return E_UNEXPECTED_;
        LCID lcid = 0;
        box->ptr->GetLCID(&lcid);
        if (notify_state >= 0) box->ptr->OnStateChange(notify_state);
        return S_OK;
    }
    HRESULT WINAPI GetScriptSite(const GUID &riid, void **ppvObject) override
    {
        if (!ppvObject || !tt_mem_writable(ppvObject, sizeof(void *))) return E_POINTER;
        *ppvObject = nullptr;
        const GUID *p = tt_refiid_ptr(riid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        ComBox<IActiveScriptSite_> s;
        pthread_mutex_lock(&rt_->mu);
        s = rt_->site;
        pthread_mutex_unlock(&rt_->mu);
        if (!s) return S_FALSE;
        return s->ptr->QueryInterface(riid, ppvObject);
    }
    HRESULT WINAPI SetScriptState(LONG ss) override
    {
        if (ss < 0 || ss > 5) return E_INVALIDARG;
        if (ss == 4) return Close();
        ComBox<IActiveScriptSite_> notify;
        pthread_mutex_lock(&mu_);
        if (state_ == 4) { pthread_mutex_unlock(&mu_); return E_UNEXPECTED_; }
        state_ = ss;
        pthread_mutex_unlock(&mu_);
        pthread_mutex_lock(&rt_->mu);
        notify = rt_->site;
        pthread_mutex_unlock(&rt_->mu);
        if (notify) notify->ptr->OnStateChange(ss);
        return S_OK;
    }
    HRESULT WINAPI GetScriptState(LONG *pssState) override
    {
        if (!pssState || !tt_mem_writable(pssState, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        *pssState = state_;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Close() override
    {
        ComBox<IActiveScriptSite_> old;
        ComBox<ScriptDispatchObj> gd;
        std::vector<ScriptNamedItem> old_items;
        pthread_mutex_lock(&mu_);
        state_ = 4; /* SCRIPTSTATE_CLOSED */
        gd = global_disp_;
        pthread_mutex_unlock(&mu_);
        pthread_mutex_lock(&rt_->mu);
        rt_->closed = true;
        rt_->option_explicit = false;
        old.swap(rt_->site);
        old_items.swap(rt_->named_items);
        pthread_mutex_unlock(&rt_->mu);
        for (auto &it : old_items) {
            if (it.code_disp) it.code_disp->ptr->clear_props();
        }
        old_items.clear();
        clear_runtime_protos();
        if (gd) gd->ptr->clear_tree();
        if (old) old->ptr->OnStateChange(4);
        return S_OK;
    }
    HRESULT WINAPI AddNamedItem(const WCHAR *pstrName, DWORD dwFlags) override
    {
        std::u16string nm;
        if (!safe_read_wstr(pstrName, &nm, false) || nm.empty()) return E_INVALIDARG;
        ComBox<IActiveScriptSite_> site_ref;
        pthread_mutex_lock(&mu_);
        bool closed = (state_ == 4);
        pthread_mutex_unlock(&mu_);
        if (closed) return E_UNEXPECTED_;
        pthread_mutex_lock(&rt_->mu);
        site_ref = rt_->site;
        pthread_mutex_unlock(&rt_->mu);
        if (!site_ref) return E_UNEXPECTED_;

        ComBox<IUnknown> unk_box;
        if (dwFlags & 0x8u /* SCRIPTITEM_GLOBALMEMBERS */) {
            IUnknown *unk = nullptr;
            if (SUCCEEDED(site_ref->ptr->GetItemInfo(reinterpret_cast<const WCHAR *>(nm.c_str()),
                                                     1u /* SCRIPTINFO_IUNKNOWN */, &unk, nullptr)) &&
                unk && probe_com_ptr(unk)) {
                unk_box = adopt_com(unk);
            }
        }
        ComBox<IUnknown> old_unk;
        bool stale = false;
        pthread_mutex_lock(&rt_->mu);
        if (rt_->closed || rt_->site != site_ref) {
            stale = true;
        } else {
            bool merged = false;
            for (auto &ni : rt_->named_items) {
                bool eq = rt_->is_vbscript ? script_ieq(ni.name, nm) : (ni.name == nm);
                if (eq) {
                    ni.flags |= dwFlags;
                    if (unk_box) {
                        old_unk.swap(ni.unk);
                        ni.unk = std::move(unk_box);
                    }
                    merged = true;
                    break;
                }
            }
            if (!merged)
                rt_->named_items.push_back({ std::move(nm), dwFlags, std::move(unk_box), {} });
        }
        pthread_mutex_unlock(&rt_->mu);
        return stale ? E_UNEXPECTED_ : S_OK;
    }
    HRESULT WINAPI AddTypeLib(const GUID &, DWORD, DWORD, DWORD) override { return S_OK; }
    HRESULT WINAPI GetScriptDispatch(const WCHAR *pstrItemName, IDispatch **ppdisp) override
    {
        if (!ppdisp || !tt_mem_writable(ppdisp, sizeof(void *))) return E_POINTER;
        *ppdisp = nullptr;
        std::u16string item;
        if (pstrItemName && !safe_read_wstr(pstrItemName, &item, true)) return E_INVALIDARG;
        ComBox<ScriptDispatchObj> gd;
        pthread_mutex_lock(&mu_);
        if (state_ == 4) { pthread_mutex_unlock(&mu_); return E_UNEXPECTED_; }
        gd = global_disp_;
        pthread_mutex_unlock(&mu_);
        if (!item.empty()) {
            bool found = false, is_global = false, is_code = false;
            ComBox<ScriptDispatchObj> existing_cd;
            pthread_mutex_lock(&rt_->mu);
            for (const auto &ni : rt_->named_items) {
                bool eq = rt_->is_vbscript ? script_ieq(ni.name, item) : (ni.name == item);
                if (eq) {
                    found = true;
                    is_global = (ni.flags & 0x8u /* SCRIPTITEM_GLOBALMEMBERS */) != 0;
                    is_code = (ni.flags & 0x200u /* SCRIPTITEM_CODEONLY */) != 0;
                    existing_cd = ni.code_disp;
                    break;
                }
            }
            pthread_mutex_unlock(&rt_->mu);
            if (!found) return E_INVALIDARG;
            if (is_global) {
                if (!gd) return E_UNEXPECTED_;
                gd->ptr->AddRef();
                *ppdisp = static_cast<IDispatch *>(gd->ptr);
                return S_OK;
            }
            if (!is_code) return E_INVALIDARG;
            if (!existing_cd) {
                auto *cd = new (std::nothrow) ScriptDispatchObj(rt_, u"Global");
                if (!cd) return E_OUTOFMEMORY;
                ComBox<ScriptDispatchObj> fresh = adopt_com(cd);
                bool stale = false;
                pthread_mutex_lock(&rt_->mu);
                if (rt_->closed) {
                    stale = true;
                } else {
                    for (auto &ni : rt_->named_items) {
                        bool eq = rt_->is_vbscript ? script_ieq(ni.name, item) : (ni.name == item);
                        if (eq) {
                            if (!ni.code_disp) ni.code_disp = fresh;
                            existing_cd = ni.code_disp;
                            break;
                        }
                    }
                    if (!existing_cd) stale = true;
                }
                pthread_mutex_unlock(&rt_->mu);
                if (stale) return E_UNEXPECTED_;
            }
            existing_cd->ptr->AddRef();
            *ppdisp = static_cast<IDispatch *>(existing_cd->ptr);
            return S_OK;
        }
        if (!gd) return E_UNEXPECTED_;
        gd->ptr->AddRef();
        *ppdisp = static_cast<IDispatch *>(gd->ptr);
        return S_OK;
    }
    HRESULT WINAPI GetCurrentScriptThreadID(DWORD *pstidThread) override
    {
        if (!pstidThread || !tt_mem_writable(pstidThread, sizeof(DWORD))) return E_POINTER;
        auto gct = lookup_fn<DWORD (WINAPI *)()>("kernel32", "GetCurrentThreadId");
        *pstidThread = gct ? gct() : 1;
        return S_OK;
    }
    HRESULT WINAPI GetScriptThreadID(DWORD dwWin32ThreadId, DWORD *pstidThread) override
    {
        if (!pstidThread || !tt_mem_writable(pstidThread, sizeof(DWORD))) return E_POINTER;
        *pstidThread = dwWin32ThreadId;
        return S_OK;
    }
    HRESULT WINAPI GetScriptThreadState(DWORD, LONG *pstsState) override
    {
        if (!pstsState || !tt_mem_writable(pstsState, sizeof(LONG))) return E_POINTER;
        *pstsState = 0; /* SCRIPTTHREADSTATE_NOTINSCRIPT */
        return S_OK;
    }
    HRESULT WINAPI InterruptScriptThread(DWORD, const EXCEPINFO *, DWORD) override { return S_OK; }
    HRESULT WINAPI Clone(IActiveScript_ **ppscript) override
    {
        if (!ppscript || !tt_mem_writable(ppscript, sizeof(void *))) return E_POINTER;
        auto *cl = new (std::nothrow) ActiveScriptEngineObj(u16_to_utf8(lang_name_).c_str());
        if (!cl) { *ppscript = nullptr; return E_OUTOFMEMORY; }
        *ppscript = cl;
        return S_OK;
    }
};

/* ================================================================== 4. msscript.ocx (6 classes) */

struct IScriptProcedure_ : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI get_NumArgs(LONG *pcArgs) = 0;
    virtual HRESULT WINAPI get_HasReturnValue(VARIANT_BOOL *pfHasReturnValue) = 0;
};

struct IScriptProcedureCollection_ : IDispatch {
    virtual HRESULT WINAPI get__NewEnum(IUnknown **ppenumProcedures) = 0;
    virtual HRESULT WINAPI get_Item(VARIANT Index, IScriptProcedure_ **ppdispProcedure) = 0;
    virtual HRESULT WINAPI get_Count(LONG *plCount) = 0;
};

struct IScriptModule_ : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI get_CodeObject(IDispatch **ppdispObject) = 0;
    virtual HRESULT WINAPI get_Procedures(IScriptProcedureCollection_ **ppdispProcedures) = 0;
    virtual HRESULT WINAPI AddCode(BSTR Code) = 0;
    virtual HRESULT WINAPI Eval(BSTR Expression, VARIANT *pvarResult) = 0;
    virtual HRESULT WINAPI ExecuteStatement(BSTR Statement) = 0;
    virtual HRESULT WINAPI Run(BSTR ProcedureName, SAFEARRAY **Parameters, VARIANT *pvarResult) = 0;
};

struct IScriptModuleCollection_ : IDispatch {
    virtual HRESULT WINAPI get__NewEnum(IUnknown **ppenumContexts) = 0;
    virtual HRESULT WINAPI get_Item(VARIANT Index, IScriptModule_ **ppmod) = 0;
    virtual HRESULT WINAPI get_Count(LONG *plCount) = 0;
    virtual HRESULT WINAPI Add(BSTR Name, VARIANT *Object, IScriptModule_ **ppmod) = 0;
};

struct IScriptError_ : IDispatch {
    virtual HRESULT WINAPI get_Number(LONG *plNumber) = 0;
    virtual HRESULT WINAPI get_Source(BSTR *pbstrSource) = 0;
    virtual HRESULT WINAPI get_Description(BSTR *pbstrDescription) = 0;
    virtual HRESULT WINAPI get_HelpFile(BSTR *pbstrHelpFile) = 0;
    virtual HRESULT WINAPI get_HelpContext(LONG *plHelpContext) = 0;
    virtual HRESULT WINAPI get_Text(BSTR *pbstrText) = 0;
    virtual HRESULT WINAPI get_Line(LONG *plLine) = 0;
    virtual HRESULT WINAPI get_Column(LONG *plColumn) = 0;
    virtual HRESULT WINAPI Clear() = 0;
};

struct IScriptControl_ : IDispatch {
    virtual HRESULT WINAPI get_Language(BSTR *pbstrLanguage) = 0;
    virtual HRESULT WINAPI put_Language(BSTR pbstrLanguage) = 0;
    virtual HRESULT WINAPI get_State(LONG *pssState) = 0;
    virtual HRESULT WINAPI put_State(LONG pssState) = 0;
    virtual HRESULT WINAPI put_SitehWnd(LONG rhs) = 0;
    virtual HRESULT WINAPI get_SitehWnd(LONG *rhs) = 0;
    virtual HRESULT WINAPI get_Timeout(LONG *plMilleseconds) = 0;
    virtual HRESULT WINAPI put_Timeout(LONG plMilleseconds) = 0;
    virtual HRESULT WINAPI get_AllowUI(VARIANT_BOOL *pfAllowUI) = 0;
    virtual HRESULT WINAPI put_AllowUI(VARIANT_BOOL pfAllowUI) = 0;
    virtual HRESULT WINAPI get_UseSafeSubset(VARIANT_BOOL *pfUseSafeSubset) = 0;
    virtual HRESULT WINAPI put_UseSafeSubset(VARIANT_BOOL pfUseSafeSubset) = 0;
    virtual HRESULT WINAPI get_Modules(IScriptModuleCollection_ **ppmods) = 0;
    virtual HRESULT WINAPI get_Error(IScriptError_ **ppse) = 0;
    virtual HRESULT WINAPI get_CodeObject(IDispatch **ppdispObject) = 0;
    virtual HRESULT WINAPI get_Procedures(IScriptProcedureCollection_ **ppdispProcedures) = 0;
    virtual HRESULT WINAPI _AboutBox() = 0;
    virtual HRESULT WINAPI AddObject(BSTR Name, IDispatch *Object, VARIANT_BOOL AddMembers) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI AddCode(BSTR Code) = 0;
    virtual HRESULT WINAPI Eval(BSTR Expression, VARIANT *pvarResult) = 0;
    virtual HRESULT WINAPI ExecuteStatement(BSTR Statement) = 0;
    virtual HRESULT WINAPI Run(BSTR ProcedureName, SAFEARRAY **Parameters, VARIANT *pvarResult) = 0;
};

class ScriptProcedureObj;
struct ScriptProcCache {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::pair<std::u16string, ScriptProcedureObj *>> live;
    ~ScriptProcCache() { pthread_mutex_destroy(&mu); }
};

class ScriptProcedureObj final : public IScriptProcedure_ {
    LONG refs_ = 1;
    std::u16string name_;
    LONG num_args_ = 0;
    VARIANT_BOOL has_ret_ = VARIANT_FALSE;
    std::shared_ptr<ScriptProcCache> cache_;
    ~ScriptProcedureObj()
    {
        if (cache_) {
            pthread_mutex_lock(&cache_->mu);
            for (auto it = cache_->live.begin(); it != cache_->live.end(); ++it) {
                if (it->second == this) { cache_->live.erase(it); break; }
            }
            pthread_mutex_unlock(&cache_->mu);
        }
    }
public:
    ScriptProcedureObj() = default;
    ScriptProcedureObj(std::u16string nm, LONG n, bool ret, std::shared_ptr<ScriptProcCache> cache = nullptr)
        : name_(std::move(nm)), num_args_(n), has_ret_(ret ? VARIANT_TRUE : VARIANT_FALSE), cache_(std::move(cache)) {}
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IScriptProcedure_) {
            AddRef(); *out = static_cast<IScriptProcedure_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = { { "Name", 0 }, { "NumArgs", 0x64 }, { "HasReturnValue", 0x65 } };
        return lookup_dispids(kNames, 3, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_Name(BSTR *pbstrName) override
    {
        if (!pbstrName || !tt_mem_writable(pbstrName, sizeof(BSTR))) return E_POINTER;
        *pbstrName = alloc_bstr(name_);
        return *pbstrName ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_NumArgs(LONG *pcArgs) override
    {
        if (!pcArgs || !tt_mem_writable(pcArgs, sizeof(LONG))) return E_POINTER;
        *pcArgs = num_args_;
        return S_OK;
    }
    HRESULT WINAPI get_HasReturnValue(VARIANT_BOOL *pfHasReturnValue) override
    {
        if (!pfHasReturnValue || !tt_mem_writable(pfHasReturnValue, sizeof(VARIANT_BOOL))) return E_POINTER;
        *pfHasReturnValue = has_ret_;
        return S_OK;
    }
};

struct ScriptProcInfo {
    std::u16string name;
    LONG num_args = 0;
    bool has_ret = true;
};

struct ScriptProcStore {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<ScriptProcInfo> procs;
    ~ScriptProcStore() { pthread_mutex_destroy(&mu); }
    void clear() { pthread_mutex_lock(&mu); procs.clear(); pthread_mutex_unlock(&mu); }
    void add_from_code(const std::u16string &code)
    {
        auto is_id_start = [](char16_t c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
        };
        auto is_id_char = [&](char16_t c) { return is_id_start(c) || (c >= '0' && c <= '9'); };
        auto is_ws = [](char16_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
        std::vector<ScriptProcInfo> found;
        const size_t n = code.size();
        for (size_t i = 0; i < n; ) {
            char16_t ch = code[i];
            if (ch == '"' || ch == '\'') {
                if (ch == '\'') {
                    /* VBScript line comment or JS single-quoted string: advance to newline or matching quote */
                    size_t j = i + 1;
                    while (j < n && code[j] != '\n' && code[j] != '\'') {
                        if (code[j] == '\\' && j + 1 < n) j++;
                        j++;
                    }
                    i = (j < n) ? j + 1 : n;
                } else {
                    size_t j = i + 1;
                    while (j < n && code[j] != '"') {
                        if (code[j] == '\\' && j + 1 < n) j++;
                        j++;
                    }
                    i = (j < n) ? j + 1 : n;
                }
                continue;
            }
            if (ch == '/' && i + 1 < n && code[i + 1] == '/') {
                while (i < n && code[i] != '\n') i++;
                continue;
            }
            if (ch == '/' && i + 1 < n && code[i + 1] == '*') {
                i += 2;
                while (i + 1 < n && !(code[i] == '*' && code[i + 1] == '/')) i++;
                i = (i + 1 < n) ? i + 2 : n;
                continue;
            }
            if (!is_id_start(ch)) { i++; continue; }
            size_t tok_s = i;
            while (i < n && is_id_char(code[i])) i++;
            std::u16string kw = code.substr(tok_s, i - tok_s);
            bool is_fn = ascii_ieq_cstr(kw, "function");
            bool is_sub = !is_fn && ascii_ieq_cstr(kw, "sub");
            if (!is_fn && !is_sub) continue;
            /* Skip "End Function" / "End Sub" / "Exit Function" / "Exit Sub" */
            size_t p = tok_s;
            while (p > 0 && (code[p - 1] == ' ' || code[p - 1] == '\t')) p--;
            if (p > 0 && is_id_char(code[p - 1])) {
                size_t pe = p;
                while (p > 0 && is_id_char(code[p - 1])) p--;
                std::u16string prev = code.substr(p, pe - p);
                if (ascii_ieq_cstr(prev, "end") || ascii_ieq_cstr(prev, "exit")) continue;
            }
            size_t j = i;
            while (j < n && is_ws(code[j])) j++;
            if (j >= n || !is_id_start(code[j])) continue;
            size_t nm_s = j;
            while (j < n && is_id_char(code[j])) j++;
            std::u16string nm = code.substr(nm_s, j - nm_s);
            while (j < n && is_ws(code[j])) j++;
            LONG nargs = 0;
            if (j < n && code[j] == '(') {
                j++;
                size_t ps = j;
                while (j < n && code[j] != ')' && code[j] != '\n') j++;
                if (j < n && code[j] == ')') {
                    bool any_tok = false;
                    for (size_t k = ps; k < j; k++) {
                        if (code[k] == ',') { if (any_tok) { nargs++; any_tok = false; } }
                        else if (!is_ws(code[k])) any_tok = true;
                    }
                    if (any_tok) nargs++;
                    j++;
                }
            }
            found.push_back({ std::move(nm), nargs, is_fn });
            i = j;
        }
        if (found.empty()) return;
        pthread_mutex_lock(&mu);
        for (auto &f : found) {
            bool updated = false;
            for (auto &ex : procs) {
                if (ascii_ieq(ex.name, f.name)) { ex = std::move(f); updated = true; break; }
            }
            if (!updated) procs.push_back(std::move(f));
        }
        pthread_mutex_unlock(&mu);
    }
};

struct ScriptHostState;

class ScriptProcedureCollectionObj final : public IScriptProcedureCollection_ {
    LONG refs_ = 1;
    std::shared_ptr<ScriptProcStore> store_;
    ScriptHostState *host_ = nullptr;
    std::u16string mod_name_ = u"Global";
    std::shared_ptr<ScriptProcCache> cache_ = std::make_shared<ScriptProcCache>();
    pthread_mutex_t ti_mu_ = PTHREAD_MUTEX_INITIALIZER;
    GuestRef<ITypeInfo> *cached_ti_ = nullptr;
    GuestRef<ITypeComp> *cached_tc_ = nullptr;
    LONG cached_gen_ = -1;
    LONG cached_ti_code_gen_ = -1;
    LONG cached_code_gen_ = -1;
    LONG cache_reset_gen_ = -1;
    LONG cache_code_gen_ = -1;
    bool have_count_ = false;
    LONG cached_count_ = 0;
    ~ScriptProcedureCollectionObj();
    ITypeInfo *get_type_info();
    HRESULT get_type_comp(ITypeInfo *ti, ITypeComp **out);
public:
    explicit ScriptProcedureCollectionObj(std::shared_ptr<ScriptProcStore> st = nullptr,
                                          ScriptHostState *host = nullptr,
                                          std::u16string mod_name = u"Global");
    ScriptProcedureObj *find_cached(const std::u16string &nm);
    ScriptProcedureObj *get_or_create_proc(const std::u16string &nm, LONG num_args, bool has_ret)
    {
        if (ScriptProcedureObj *hit = find_cached(nm)) return hit;
        auto *po = new (std::nothrow) ScriptProcedureObj(nm, num_args, has_ret, cache_);
        if (!po) return nullptr;
        if (cache_) {
            pthread_mutex_lock(&cache_->mu);
            for (const auto &kv : cache_->live) {
                if (ascii_ieq(kv.first, nm) && kv.second && kv.second->try_addref()) {
                    ScriptProcedureObj *existing = kv.second;
                    pthread_mutex_unlock(&cache_->mu);
                    po->Release();
                    return existing;
                }
            }
            cache_->live.push_back({ nm, po });
            pthread_mutex_unlock(&cache_->mu);
        }
        return po;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IScriptProcedureColl_) {
            AddRef(); *out = static_cast<IScriptProcedureCollection_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = { { "Item", 0 }, { "Count", 1 }, { "_NewEnum", -4 } };
        return lookup_dispids(kNames, 3, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI get__NewEnum(IUnknown **pp) override;
    HRESULT WINAPI get_Item(VARIANT Index, IScriptProcedure_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        VARIANT v;
        if (FAILED(unwrap_byref_readonly(&Index, &v))) return E_INVALIDARG;
        bool is_name = false;
        std::u16string nm;
        LONG idx = 0;
        if (v.vt == VT_BSTR) {
            if (!safe_read_wstr(v.bstrVal, &nm, true)) return E_INVALIDARG;
            is_name = true;
        } else {
            double dv = 0.0;
            bool ok = false;
            switch (v.vt) {
            case VT_I4:   dv = (double)v.lVal; ok = true; break;
            case VT_I2:   dv = (double)v.iVal; ok = true; break;
            case VT_UI4:  dv = (double)v.ulVal; ok = true; break;
            case VT_UI2:  dv = (double)v.uiVal; ok = true; break;
            case VT_I1:   dv = (double)v.cVal; ok = true; break;
            case VT_UI1:  dv = (double)v.bVal; ok = true; break;
            case VT_INT:  dv = (double)v.intVal; ok = true; break;
            case VT_UINT: dv = (double)v.uintVal; ok = true; break;
            case VT_R4:   dv = (double)v.fltVal; ok = true; break;
            case VT_R8:   dv = v.dblVal; ok = true; break;
            default: break;
            }
            if (!ok || !__builtin_isfinite(dv) || dv < 1.0 || dv > (double)INT32_MAX) return CTL_E_SUBSCRIPT_RANGE_;
            idx = (LONG)dv;
        }
        if (is_name) {
            if (ScriptProcedureObj *cached = find_cached(nm)) { *pp = cached; return S_OK; }
        }
        if (ITypeInfo *ti = get_type_info()) {
            HRESULT hr = CTL_E_SUBSCRIPT_RANGE_;
            if (is_name) {
                ITypeComp *tc = nullptr;
                hr = get_type_comp(ti, &tc);
                if (FAILED(hr) || !tc) {
                    ti->Release();
                    return FAILED(hr) ? hr : E_NOINTERFACE;
                }
                BSTR bn = alloc_bstr(nm);
                if (!bn) { tc->Release(); ti->Release(); return E_OUTOFMEMORY; }
                typedef ULONG (WINAPI *lhash_fn)(int, LCID, const WCHAR *);
                static void *s_lhash = nullptr;
                auto pLHash = (lhash_fn)tt_cached_builtin(&s_lhash, "oleaut32", "LHashValOfNameSys");
                ULONG hash = pLHash ? pLHash(TT_64 ? 3 /* SYS_WIN64 */ : 1 /* SYS_WIN32 */, 0x0400 /* LOCALE_USER_DEFAULT */, bn) : 0;
                ITypeInfo *ti2 = nullptr;
                int dk = 0;
                BINDPTR bp = {};
                hr = tc->Bind(bn, hash, 1 /* INVOKE_FUNC */, &ti2, &dk, &bp);
                tt_SysFreeString(bn);
                tc->Release();
                if (SUCCEEDED(hr) && dk == 1 /* DESCKIND_FUNCDESC */ && bp.lpfuncdesc && ti2) {
                    BSTR fn_bstr = nullptr;
                    UINT got = 0;
                    std::u16string fn_nm = nm;
                    if (SUCCEEDED(ti2->GetNames(bp.lpfuncdesc->memid, &fn_bstr, 1, &got)) && got > 0 && fn_bstr) {
                        safe_read_wstr(fn_bstr, &fn_nm, true);
                        tt_SysFreeString(fn_bstr);
                    }
                    LONG nargs = (LONG)bp.lpfuncdesc->cParams;
                    bool hret = bp.lpfuncdesc->elemdescFunc.tdesc.vt != 24 /* VT_VOID */;
                    ti2->ReleaseFuncDesc(bp.lpfuncdesc);
                    ti2->Release();
                    ti->Release();
                    auto *po = get_or_create_proc(fn_nm, nargs, hret);
                    if (!po) return E_OUTOFMEMORY;
                    *pp = po;
                    return S_OK;
                }
                if (ti2) {
                    if (dk == 1 && bp.lpfuncdesc) ti2->ReleaseFuncDesc(bp.lpfuncdesc);
                    else if ((dk == 2 || dk == 4) && bp.lpvardesc) ti2->ReleaseVarDesc(bp.lpvardesc);
                    ti2->Release();
                }
                if (dk == 3 && bp.lptcomp) {
                    bp.lptcomp->Release();
                }
                ti->Release();
                return FAILED(hr) ? hr : (HRESULT)0x800A0005u /* CTL_E_ILLEGALFUNCTIONCALL */;
            } else {
                FUNCDESC *fd = nullptr;
                hr = ti->GetFuncDesc((UINT)(idx - 1), &fd);
                if (SUCCEEDED(hr) && fd) {
                    BSTR fn_bstr = nullptr;
                    UINT got = 0;
                    std::u16string fn_nm;
                    if (SUCCEEDED(ti->GetNames(fd->memid, &fn_bstr, 1, &got)) && got > 0 && fn_bstr) {
                        safe_read_wstr(fn_bstr, &fn_nm, true);
                        tt_SysFreeString(fn_bstr);
                    }
                    LONG nargs = (LONG)fd->cParams;
                    bool hret = fd->elemdescFunc.tdesc.vt != 24 /* VT_VOID */;
                    ti->ReleaseFuncDesc(fd);
                    ti->Release();
                    auto *po = get_or_create_proc(fn_nm, nargs, hret);
                    if (!po) return E_OUTOFMEMORY;
                    *pp = po;
                    return S_OK;
                }
                ti->Release();
                return FAILED(hr) ? hr : CTL_E_SUBSCRIPT_RANGE_;
            }
        }
        if (!store_) return CTL_E_SUBSCRIPT_RANGE_;
        ScriptProcInfo hit{};
        bool found = false;
        pthread_mutex_lock(&store_->mu);
        if (is_name) {
            for (const auto &p : store_->procs) {
                if (ascii_ieq(p.name, nm)) { hit = p; found = true; break; }
            }
        } else if (idx >= 1 && (size_t)idx <= store_->procs.size()) {
            hit = store_->procs[(size_t)(idx - 1)];
            found = true;
        }
        pthread_mutex_unlock(&store_->mu);
        if (!found) return CTL_E_SUBSCRIPT_RANGE_;
        auto *po = get_or_create_proc(hit.name, hit.num_args, hit.has_ret);
        if (!po) return E_OUTOFMEMORY;
        *pp = po;
        return S_OK;
    }
    HRESULT WINAPI get_Count(LONG *plCount) override;
};

class ScriptProcEnum final : public IEnumVARIANT_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ScriptProcedureCollectionObj *col_ = nullptr;
    ITypeInfo *ti_ = nullptr;
    UINT count_ = 0;
    UINT pos_ = 0;
    ~ScriptProcEnum()
    {
        if (ti_) ti_->Release();
        if (col_) col_->Release();
        pthread_mutex_destroy(&mu_);
    }
public:
    ScriptProcEnum(ScriptProcedureCollectionObj *col, ITypeInfo *ti, UINT count, UINT pos = 0)
        : col_(col), ti_(ti), count_(count), pos_(pos)
    {
        if (col_) col_->AddRef();
        if (ti_) ti_->AddRef();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IEnumVARIANT_) {
            AddRef(); *out = static_cast<IEnumVARIANT_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) override
    {
        if (!rgVar) return E_POINTER;
        if (pCeltFetched) {
            if (!tt_mem_writable(pCeltFetched, sizeof(ULONG))) return E_POINTER;
            *pCeltFetched = 0;
        }
        if (celt == 0) return S_OK;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes) || !tt_mem_writable(rgVar, bytes))
            return E_POINTER;
        ULONG fetched = 0;
        for (ULONG i = 0; i < celt; ++i) {
            UINT idx = 0;
            pthread_mutex_lock(&mu_);
            if (pos_ >= count_) { pthread_mutex_unlock(&mu_); break; }
            idx = pos_++;
            pthread_mutex_unlock(&mu_);
            FUNCDESC *fd = nullptr;
            if (!ti_ || FAILED(ti_->GetFuncDesc(idx, &fd)) || !fd) break;
            BSTR fn_bstr = nullptr;
            UINT got = 0;
            std::u16string fn_nm;
            if (SUCCEEDED(ti_->GetNames(fd->memid, &fn_bstr, 1, &got)) && got > 0 && fn_bstr) {
                safe_read_wstr(fn_bstr, &fn_nm, true);
                tt_SysFreeString(fn_bstr);
            }
            LONG nargs = (LONG)fd->cParams;
            bool hret = fd->elemdescFunc.tdesc.vt != 24 /* VT_VOID */;
            ti_->ReleaseFuncDesc(fd);
            auto *po = col_->get_or_create_proc(fn_nm, nargs, hret);
            if (!po) {
                for (ULONG j = 0; j < fetched; ++j) tt_VariantClear(&rgVar[j]);
                return E_OUTOFMEMORY;
            }
            tt_VariantInit(&rgVar[fetched]);
            rgVar[fetched].vt = VT_DISPATCH;
            rgVar[fetched].pdispVal = po;
            fetched++;
        }
        if (pCeltFetched) *pCeltFetched = fetched;
        return (fetched == celt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        pthread_mutex_lock(&mu_);
        UINT avail = (pos_ < count_) ? (count_ - pos_) : 0;
        bool ok = celt <= avail;
        pos_ = ok ? (pos_ + (UINT)celt) : count_;
        pthread_mutex_unlock(&mu_);
        return ok ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&mu_);
        pos_ = 0;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = nullptr;
        pthread_mutex_lock(&mu_);
        UINT cur = pos_;
        pthread_mutex_unlock(&mu_);
        auto *cl = new (std::nothrow) ScriptProcEnum(col_, ti_, count_, cur);
        if (!cl) return E_OUTOFMEMORY;
        *ppEnum = cl;
        return S_OK;
    }
};

struct ScriptHostState {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    GuestRef<IActiveScript_> *engine = nullptr;
    GuestRef<IActiveScriptParse_> *parse = nullptr;
    std::vector<std::pair<std::u16string, GuestRef<IUnknown> *>> items;
    std::shared_ptr<ScriptProcStore> global_procs = std::make_shared<ScriptProcStore>();
    LONG reset_gen = 0;
    LONG code_gen = 0;
    LONG started = 1;

    void addref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL) == 0) {
            set_engine(nullptr, nullptr);
            clear_items();
            pthread_mutex_destroy(&mu_);
            delete this;
        }
    }
    void take_items(std::vector<std::pair<std::u16string, GuestRef<IUnknown> *>> *old)
    {
        pthread_mutex_lock(&mu_);
        old->swap(items);
        pthread_mutex_unlock(&mu_);
    }
    void clear_items()
    {
        std::vector<std::pair<std::u16string, GuestRef<IUnknown> *>> old;
        take_items(&old);
        for (auto &kv : old) if (kv.second) kv.second->drop();
    }
    void exchange_engine(GuestRef<IActiveScript_> *ne, GuestRef<IActiveScriptParse_> *np,
                         GuestRef<IActiveScript_> **oe, GuestRef<IActiveScriptParse_> **op)
    {
        pthread_mutex_lock(&mu_);
        *oe = engine; engine = ne;
        *op = parse; parse = np;
        pthread_mutex_unlock(&mu_);
        __atomic_add_fetch(&reset_gen, 1, __ATOMIC_ACQ_REL);
        __atomic_add_fetch(&code_gen, 1, __ATOMIC_ACQ_REL);
    }
    void set_engine(IActiveScript_ *e, IActiveScriptParse_ *p)
    {
        GuestRef<IActiveScript_> *ne = nullptr;
        if (e) { ne = new (std::nothrow) GuestRef<IActiveScript_>(e); if (ne) e->AddRef(); }
        GuestRef<IActiveScriptParse_> *np = nullptr;
        if (p) { np = new (std::nothrow) GuestRef<IActiveScriptParse_>(p); if (np) p->AddRef(); }
        GuestRef<IActiveScript_> *oe = nullptr;
        GuestRef<IActiveScriptParse_> *op = nullptr;
        exchange_engine(ne, np, &oe, &op);
        if (op) op->drop();
        if (oe) oe->drop();
    }
    IActiveScript_ *get_engine()
    {
        GuestRef<IActiveScript_> *g = nullptr;
        pthread_mutex_lock(&mu_);
        g = engine;
        if (g) g->grab();
        pthread_mutex_unlock(&mu_);
        if (!g) return nullptr;
        IActiveScript_ *e = g->ptr_;
        e->AddRef();
        g->drop();
        return e;
    }
    IActiveScriptParse_ *get_parse()
    {
        GuestRef<IActiveScriptParse_> *g = nullptr;
        pthread_mutex_lock(&mu_);
        g = parse;
        if (g) g->grab();
        pthread_mutex_unlock(&mu_);
        if (!g) return nullptr;
        IActiveScriptParse_ *p = g->ptr_;
        p->AddRef();
        g->drop();
        return p;
    }
    void set_item(const std::u16string &name, IUnknown *unk)
    {
        GuestRef<IUnknown> *gr = nullptr;
        if (unk) { gr = new (std::nothrow) GuestRef<IUnknown>(unk); if (gr) unk->AddRef(); }
        GuestRef<IUnknown> *old = nullptr;
        pthread_mutex_lock(&mu_);
        bool found = false;
        for (auto &kv : items) {
            if (ascii_ieq(kv.first, name)) {
                old = kv.second;
                kv.second = gr;
                found = true;
                break;
            }
        }
        if (!found && gr) items.push_back({ name, gr });
        pthread_mutex_unlock(&mu_);
        if (old) old->drop();
    }
    IUnknown *find_item(const std::u16string &name)
    {
        GuestRef<IUnknown> *found = nullptr;
        pthread_mutex_lock(&mu_);
        for (auto &kv : items) {
            if (ascii_ieq(kv.first, name) && kv.second) {
                found = kv.second;
                found->grab();
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        if (!found) return nullptr;
        IUnknown *u = found->ptr_;
        u->AddRef();
        found->drop();
        return u;
    }
};

ScriptProcedureCollectionObj::ScriptProcedureCollectionObj(std::shared_ptr<ScriptProcStore> st,
                                                           ScriptHostState *host,
                                                           std::u16string mod_name)
    : store_(std::move(st)), host_(host), mod_name_(std::move(mod_name))
{
    if (host_) host_->addref();
}

ScriptProcedureCollectionObj::~ScriptProcedureCollectionObj()
{
    GuestRef<ITypeInfo> *oti = nullptr;
    GuestRef<ITypeComp> *otc = nullptr;
    pthread_mutex_lock(&ti_mu_);
    oti = cached_ti_; cached_ti_ = nullptr;
    otc = cached_tc_; cached_tc_ = nullptr;
    pthread_mutex_unlock(&ti_mu_);
    if (otc) otc->drop();
    if (oti) oti->drop();
    pthread_mutex_destroy(&ti_mu_);
    if (host_) host_->release();
}

ScriptProcedureObj *ScriptProcedureCollectionObj::find_cached(const std::u16string &nm)
{
    if (!cache_) return nullptr;
    LONG rgen = host_ ? __atomic_load_n(&host_->reset_gen, __ATOMIC_ACQUIRE) : 0;
    LONG cgen = host_ ? __atomic_load_n(&host_->code_gen, __ATOMIC_ACQUIRE) : 0;
    ScriptProcedureObj *hit = nullptr;
    pthread_mutex_lock(&cache_->mu);
    if (cache_reset_gen_ != rgen || cache_code_gen_ != cgen) {
        cache_->live.clear();
        cache_reset_gen_ = rgen;
        cache_code_gen_ = cgen;
    }
    for (const auto &kv : cache_->live) {
        if (ascii_ieq(kv.first, nm) && kv.second && kv.second->try_addref()) {
            hit = kv.second;
            break;
        }
    }
    pthread_mutex_unlock(&cache_->mu);
    return hit;
}

ITypeInfo *ScriptProcedureCollectionObj::get_type_info()
{
    if (!host_) return nullptr;
    LONG gen = __atomic_load_n(&host_->reset_gen, __ATOMIC_ACQUIRE);
    LONG cgen = __atomic_load_n(&host_->code_gen, __ATOMIC_ACQUIRE);
    GuestRef<ITypeInfo> *hit = nullptr;
    GuestRef<ITypeInfo> *old_ti = nullptr;
    GuestRef<ITypeComp> *old_tc = nullptr;
    pthread_mutex_lock(&ti_mu_);
    if (cached_ti_ && cached_gen_ == gen && cached_ti_code_gen_ == cgen) {
        hit = cached_ti_;
        hit->grab();
    } else if (cached_ti_ || cached_tc_) {
        old_ti = cached_ti_; cached_ti_ = nullptr;
        old_tc = cached_tc_; cached_tc_ = nullptr;
    }
    pthread_mutex_unlock(&ti_mu_);
    if (old_tc) old_tc->drop();
    if (old_ti) old_ti->drop();
    if (hit) {
        ITypeInfo *ti = hit->ptr_;
        ti->AddRef();
        hit->drop();
        return ti;
    }
    IActiveScript_ *eng = host_->get_engine();
    if (!eng) return nullptr;
    if (__atomic_exchange_n(&host_->started, 1, __ATOMIC_ACQ_REL) == 0)
        (void)eng->SetScriptState(1 /* SCRIPTSTATE_STARTED */);
    const WCHAR *item_nm = ascii_ieq_cstr(mod_name_, "Global") ? nullptr
        : reinterpret_cast<const WCHAR *>(mod_name_.c_str());
    IDispatch *disp = nullptr;
    HRESULT hr = eng->GetScriptDispatch(item_nm, &disp);
    eng->Release();
    if (FAILED(hr) || !disp) return nullptr;
    ITypeInfo *ti = nullptr;
    hr = disp->GetTypeInfo(0, 0x0400 /* LOCALE_USER_DEFAULT */, &ti);
    disp->Release();
    if (FAILED(hr) || !ti) return nullptr;
    auto *nti = new (std::nothrow) GuestRef<ITypeInfo>(ti);
    if (nti) {
        ti->AddRef();
        GuestRef<ITypeInfo> *prev_ti = nullptr;
        GuestRef<ITypeComp> *prev_tc = nullptr;
        pthread_mutex_lock(&ti_mu_);
        if (__atomic_load_n(&host_->reset_gen, __ATOMIC_ACQUIRE) == gen &&
            __atomic_load_n(&host_->code_gen, __ATOMIC_ACQUIRE) == cgen &&
            cached_gen_ <= gen) {
            prev_ti = cached_ti_; cached_ti_ = nti; nti = nullptr;
            prev_tc = cached_tc_; cached_tc_ = nullptr;
            cached_gen_ = gen;
            cached_ti_code_gen_ = cgen;
        }
        pthread_mutex_unlock(&ti_mu_);
        if (prev_tc) prev_tc->drop();
        if (prev_ti) prev_ti->drop();
        if (nti) nti->drop();
    }
    return ti;
}

HRESULT ScriptProcedureCollectionObj::get_type_comp(ITypeInfo *ti, ITypeComp **out)
{
    *out = nullptr;
    if (!ti || !host_) return E_NOINTERFACE;
    LONG gen = __atomic_load_n(&host_->reset_gen, __ATOMIC_ACQUIRE);
    LONG cgen = __atomic_load_n(&host_->code_gen, __ATOMIC_ACQUIRE);
    GuestRef<ITypeComp> *hit = nullptr;
    pthread_mutex_lock(&ti_mu_);
    if (cached_tc_ && cached_gen_ == gen && cached_ti_code_gen_ == cgen) {
        hit = cached_tc_;
        hit->grab();
    }
    pthread_mutex_unlock(&ti_mu_);
    if (hit) {
        ITypeComp *tc = hit->ptr_;
        tc->AddRef();
        hit->drop();
        *out = tc;
        return S_OK;
    }
    ITypeComp *tc = nullptr;
    HRESULT hr = ti->QueryInterface(IID_ITypeComp_, (void **)&tc);
    if (FAILED(hr) || !tc) return FAILED(hr) ? hr : E_NOINTERFACE;
    auto *ntc = new (std::nothrow) GuestRef<ITypeComp>(tc);
    if (ntc) {
        tc->AddRef();
        GuestRef<ITypeComp> *prev = nullptr;
        pthread_mutex_lock(&ti_mu_);
        if (cached_gen_ == gen && cached_ti_code_gen_ == cgen) { prev = cached_tc_; cached_tc_ = ntc; ntc = nullptr; }
        pthread_mutex_unlock(&ti_mu_);
        if (prev) prev->drop();
        if (ntc) ntc->drop();
    }
    *out = tc;
    return S_OK;
}

HRESULT WINAPI ScriptProcedureCollectionObj::get_Count(LONG *plCount)
{
    if (!plCount || !tt_mem_writable(plCount, sizeof(LONG))) return E_POINTER;
    LONG cgen = host_ ? __atomic_load_n(&host_->code_gen, __ATOMIC_ACQUIRE) : 0;
    pthread_mutex_lock(&ti_mu_);
    if (have_count_ && cached_code_gen_ == cgen) {
        *plCount = cached_count_;
        pthread_mutex_unlock(&ti_mu_);
        return S_OK;
    }
    pthread_mutex_unlock(&ti_mu_);
    if (ITypeInfo *ti = get_type_info()) {
        TYPEATTR *ta = nullptr;
        HRESULT hr = ti->GetTypeAttr(&ta);
        if (SUCCEEDED(hr) && ta) {
            LONG c = (LONG)ta->cFuncs;
            ti->ReleaseTypeAttr(ta);
            ti->Release();
            pthread_mutex_lock(&ti_mu_);
            if (!host_ || __atomic_load_n(&host_->code_gen, __ATOMIC_ACQUIRE) == cgen) {
                cached_count_ = c;
                cached_code_gen_ = cgen;
                have_count_ = true;
            }
            pthread_mutex_unlock(&ti_mu_);
            *plCount = c;
            return S_OK;
        }
        ti->Release();
    }
    LONG cnt = 0;
    if (store_) {
        pthread_mutex_lock(&store_->mu);
        cnt = (LONG)store_->procs.size();
        pthread_mutex_unlock(&store_->mu);
    }
    *plCount = cnt;
    return S_OK;
}

HRESULT WINAPI ScriptProcedureCollectionObj::get__NewEnum(IUnknown **pp)
{
    if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
    *pp = nullptr;
    if (ITypeInfo *ti = get_type_info()) {
        TYPEATTR *ta = nullptr;
        HRESULT hr = ti->GetTypeAttr(&ta);
        if (SUCCEEDED(hr) && ta) {
            UINT cnt = ta->cFuncs;
            ti->ReleaseTypeAttr(ta);
            auto *en = new (std::nothrow) ScriptProcEnum(this, ti, cnt);
            ti->Release();
            if (!en) return E_OUTOFMEMORY;
            *pp = en;
            return S_OK;
        }
        ti->Release();
    }
    std::vector<ScriptProcInfo> snap;
    if (store_) {
        pthread_mutex_lock(&store_->mu);
        snap = store_->procs;
        pthread_mutex_unlock(&store_->mu);
    }
    std::vector<VARIANT> items;
    items.reserve(snap.size());
    for (const auto &p : snap) {
        auto *po = get_or_create_proc(p.name, p.num_args, p.has_ret);
        if (!po) {
            for (auto &v : items) tt_VariantClear(&v);
            *pp = nullptr;
            return E_OUTOFMEMORY;
        }
        VARIANT v; tt_VariantInit(&v);
        v.vt = VT_DISPATCH; v.pdispVal = po;
        items.push_back(v);
    }
    VariantEnum *en = new (std::nothrow) VariantEnum(std::move(items));
    if (!en) {
        for (auto &v : items) tt_VariantClear(&v);
        *pp = nullptr;
        return E_OUTOFMEMORY;
    }
    *pp = en;
    return S_OK;
}

class ScriptModuleObj final : public IScriptModule_ {
    LONG refs_ = 1;
    std::u16string name_;
    ScriptHostState *host_ = nullptr;
    std::shared_ptr<ScriptProcStore> procs_;
    ~ScriptModuleObj() { if (host_) host_->release(); }
public:
    explicit ScriptModuleObj(std::u16string nm = u"Global", ScriptHostState *host = nullptr)
        : name_(std::move(nm)), host_(host),
          procs_((host && ascii_ieq_cstr(name_, "Global")) ? host->global_procs : std::make_shared<ScriptProcStore>())
    {
        if (host_) host_->addref();
    }
    const std::u16string &name() const { return name_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IScriptModule_) {
            AddRef(); *out = static_cast<IScriptModule_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    void addref_internal() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Name", 0 }, { "CodeObject", 0x3e8 }, { "Procedures", 0x3e9 },
            { "AddCode", 0x7d0 }, { "Eval", 0x7d1 }, { "ExecuteStatement", 0x7d2 }, { "Run", 0x7d3 },
        };
        return lookup_dispids(kNames, 7, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Name(BSTR *pbstrName) override
    {
        if (!pbstrName || !tt_mem_writable(pbstrName, sizeof(BSTR))) return E_POINTER;
        *pbstrName = alloc_bstr(name_);
        return *pbstrName ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_CodeObject(IDispatch **ppdispObject) override
    {
        if (!ppdispObject || !tt_mem_writable(ppdispObject, sizeof(void *))) return E_POINTER;
        *ppdispObject = nullptr;
        if (host_) {
            IActiveScript_ *eng = host_->get_engine();
            if (eng) {
                (void)eng->SetScriptState(2 /* SCRIPTSTATE_STARTED */);
                const WCHAR *item_nm = ascii_ieq_cstr(name_, "Global") ? nullptr
                    : reinterpret_cast<const WCHAR *>(name_.c_str());
                HRESULT hr = eng->GetScriptDispatch(item_nm, ppdispObject);
                eng->Release();
                return hr;
            }
        }
        auto *obj = new (std::nothrow) EmptyDispatchObj();
        if (!obj) return E_OUTOFMEMORY;
        *ppdispObject = obj;
        return S_OK;
    }
    HRESULT WINAPI get_Procedures(IScriptProcedureCollection_ **ppdispProcedures) override
    {
        if (!ppdispProcedures || !tt_mem_writable(ppdispProcedures, sizeof(void *))) return E_POINTER;
        auto *col = new (std::nothrow) ScriptProcedureCollectionObj(procs_, host_, name_);
        if (!col) { *ppdispProcedures = nullptr; return E_OUTOFMEMORY; }
        *ppdispProcedures = col;
        return S_OK;
    }
    HRESULT WINAPI AddCode(BSTR Code) override
    {
        std::u16string c;
        if (!safe_read_wstr(Code, &c, true)) return E_INVALIDARG;
        if (host_) {
            IActiveScriptParse_ *prs = host_->get_parse();
            if (prs) {
                const WCHAR *item_nm = ascii_ieq_cstr(name_, "Global") ? nullptr
                    : reinterpret_cast<const WCHAR *>(name_.c_str());
                EXCEPINFO ei = {};
                HRESULT hr = prs->ParseScriptText(reinterpret_cast<const WCHAR *>(c.c_str()), item_nm,
                                                  nullptr, nullptr, 0, 1, 0x2 /* SCRIPTTEXT_ISVISIBLE */,
                                                  nullptr, &ei);
                if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
                if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
                if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
                prs->Release();
                if (SUCCEEDED(hr)) {
                    __atomic_add_fetch(&host_->code_gen, 1, __ATOMIC_ACQ_REL);
                    if (procs_) procs_->add_from_code(c);
                }
                return hr;
            }
            __atomic_add_fetch(&host_->code_gen, 1, __ATOMIC_ACQ_REL);
        }
        if (procs_) procs_->add_from_code(c);
        return S_OK;
    }
    HRESULT WINAPI Eval(BSTR Expression, VARIANT *pvarResult) override
    {
        if (!pvarResult || !tt_mem_writable(pvarResult, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pvarResult);
        std::u16string e;
        if (!safe_read_wstr(Expression, &e, false)) return E_INVALIDARG;
        eval_simple_expr(e, pvarResult);
        return S_OK;
    }
    HRESULT WINAPI ExecuteStatement(BSTR Statement) override
    {
        std::u16string s;
        return safe_read_wstr(Statement, &s, true) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI Run(BSTR ProcedureName, SAFEARRAY **, VARIANT *pvarResult) override
    {
        std::u16string pn;
        if (!safe_read_wstr(ProcedureName, &pn, false) || pn.empty()) return E_INVALIDARG;
        if (pvarResult) {
            if (!tt_mem_writable(pvarResult, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(pvarResult);
        }
        return S_OK;
    }
};

class ScriptModuleCollectionObj final : public IScriptModuleCollection_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ScriptHostState *host_ = nullptr;
    std::vector<ScriptModuleObj *> mods_;
    ~ScriptModuleCollectionObj()
    {
        for (ScriptModuleObj *m : mods_) m->Release();
        if (host_) host_->release();
        pthread_mutex_destroy(&mu_);
    }
public:
    explicit ScriptModuleCollectionObj(ScriptHostState *host = nullptr) : host_(host)
    {
        if (host_) host_->addref();
        if (auto *g = new (std::nothrow) ScriptModuleObj(u"Global", host_)) mods_.push_back(g);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IScriptModuleColl_) {
            AddRef(); *out = static_cast<IScriptModuleCollection_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = { { "Item", 0 }, { "Count", 1 }, { "Add", 2 }, { "_NewEnum", -4 } };
        return lookup_dispids(kNames, 4, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get__NewEnum(IUnknown **pp) override;
    size_t count_internal()
    {
        pthread_mutex_lock(&mu_);
        size_t n = mods_.size();
        pthread_mutex_unlock(&mu_);
        return n;
    }
    void snapshot_slice(size_t start, ULONG celt, std::vector<ScriptModuleObj *> *out)
    {
        pthread_mutex_lock(&mu_);
        if (start < mods_.size()) {
            size_t avail = mods_.size() - start;
            size_t take = avail < (size_t)celt ? avail : (size_t)celt;
            out->reserve(take);
            for (size_t i = 0; i < take; i++) {
                ScriptModuleObj *m = mods_[start + i];
                m->addref_internal();
                out->push_back(m);
            }
        }
        pthread_mutex_unlock(&mu_);
    }
    HRESULT WINAPI get_Item(VARIANT Index, IScriptModule_ **ppmod) override
    {
        if (!ppmod || !tt_mem_writable(ppmod, sizeof(void *))) return E_POINTER;
        *ppmod = nullptr;
        VARIANT v;
        if (deref_variant(&Index, &v) < 0) return E_INVALIDARG;
        ScriptModuleObj *found = nullptr;
        if (v.vt == VT_BSTR) {
            std::u16string nm;
            if (!safe_read_wstr(v.bstrVal, &nm, false)) return E_INVALIDARG;
            pthread_mutex_lock(&mu_);
            for (ScriptModuleObj *m : mods_) {
                if (ascii_ieq(m->name(), nm)) { found = m; found->addref_internal(); break; }
            }
            pthread_mutex_unlock(&mu_);
        } else {
            LONG idx = 0;
            if (variant_to_i4(&v, &idx) < 0) return E_INVALIDARG;
            /* 1-based index in MSScriptControl */
            pthread_mutex_lock(&mu_);
            if (idx >= 1 && (size_t)idx <= mods_.size()) { found = mods_[(size_t)(idx - 1)]; found->addref_internal(); }
            pthread_mutex_unlock(&mu_);
        }
        if (!found) return CTL_E_SUBSCRIPT_RANGE_;
        *ppmod = found;
        return S_OK;
    }
    HRESULT WINAPI get_Count(LONG *plCount) override
    {
        if (!plCount || !tt_mem_writable(plCount, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        *plCount = (LONG)mods_.size();
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Add(BSTR Name, VARIANT *Object, IScriptModule_ **ppmod) override
    {
        if (!ppmod || !tt_mem_writable(ppmod, sizeof(void *))) return E_POINTER;
        *ppmod = nullptr;
        std::u16string nm;
        if (!safe_read_wstr(Name, &nm, false) || nm.empty()) return E_INVALIDARG;
        IUnknown *obj_unk = nullptr;
        if (Object) {
            VARIANT ov;
            if (deref_variant(Object, &ov) < 0) return E_INVALIDARG;
            if (ov.vt != VT_DISPATCH && ov.vt != VT_ERROR) return E_INVALIDARG;
            if (ov.vt == VT_DISPATCH && ov.pdispVal) {
                if (!probe_com_ptr(ov.pdispVal)) return E_INVALIDARG;
                obj_unk = ov.pdispVal;
            }
        }
        pthread_mutex_lock(&mu_);
        for (ScriptModuleObj *ex : mods_) {
            if (ascii_ieq(ex->name(), nm)) {
                pthread_mutex_unlock(&mu_);
                return E_INVALIDARG;
            }
        }
        ScriptModuleObj *m = new (std::nothrow) ScriptModuleObj(nm, host_);
        if (!m) { pthread_mutex_unlock(&mu_); return E_OUTOFMEMORY; }
        mods_.push_back(m);
        m->addref_internal();
        *ppmod = m;
        pthread_mutex_unlock(&mu_);
        if (host_) {
            if (obj_unk) host_->set_item(nm, obj_unk);
            IActiveScript_ *eng = host_->get_engine();
            if (eng) {
                DWORD flags = obj_unk ? 0u : 0x200u /* SCRIPTITEM_CODEONLY */;
                (void)eng->AddNamedItem(reinterpret_cast<const WCHAR *>(nm.c_str()), flags);
                eng->Release();
            }
        }
        return S_OK;
    }
};

class ScriptModuleEnum final : public IEnumVARIANT_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ScriptModuleCollectionObj *coll_ = nullptr;
    size_t pos_ = 0;

    ~ScriptModuleEnum()
    {
        if (coll_) coll_->Release();
        pthread_mutex_destroy(&mu_);
    }
public:
    ScriptModuleEnum(ScriptModuleCollectionObj *coll, size_t start_pos) : coll_(coll), pos_(start_pos)
    {
        if (coll_) coll_->AddRef();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IEnumVARIANT_) {
            AddRef();
            *out = static_cast<IEnumVARIANT_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) override
    {
        if (!rgVar) return E_POINTER;
        if (pCeltFetched) {
            if (!tt_mem_writable(pCeltFetched, sizeof(ULONG))) return E_POINTER;
            *pCeltFetched = 0;
        }
        if (celt == 0) return S_OK;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)celt, sizeof(VARIANT), &bytes) || !tt_mem_writable(rgVar, bytes))
            return E_POINTER;

        pthread_mutex_lock(&mu_);
        size_t start = pos_;
        std::vector<ScriptModuleObj *> batch;
        coll_->snapshot_slice(start, celt, &batch);
        pos_ = start + batch.size();
        pthread_mutex_unlock(&mu_);

        for (size_t i = 0; i < batch.size(); i++) {
            tt_VariantInit(&rgVar[i]);
            rgVar[i].vt = VT_DISPATCH;
            rgVar[i].pdispVal = static_cast<IDispatch *>(batch[i]);
        }
        if (pCeltFetched) *pCeltFetched = (ULONG)batch.size();
        return (batch.size() == (size_t)celt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        pthread_mutex_lock(&mu_);
        size_t total = coll_->count_internal();
        size_t avail = (pos_ < total) ? (total - pos_) : 0;
        if ((size_t)celt <= avail) {
            pos_ += celt;
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        pos_ = total;
        pthread_mutex_unlock(&mu_);
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&mu_);
        pos_ = 0;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = nullptr;
        pthread_mutex_lock(&mu_);
        size_t cur = pos_;
        pthread_mutex_unlock(&mu_);
        auto *cl = new (std::nothrow) ScriptModuleEnum(coll_, cur);
        if (!cl) return E_OUTOFMEMORY;
        *ppEnum = cl;
        return S_OK;
    }
};

HRESULT WINAPI ScriptModuleCollectionObj::get__NewEnum(IUnknown **pp)
{
    if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
    *pp = nullptr;
    auto *en = new (std::nothrow) ScriptModuleEnum(this, 0);
    if (!en) return E_OUTOFMEMORY;
    *pp = en;
    return S_OK;
}

class ScriptErrorObj final : public IScriptError_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    LONG num_ = 0, help_ctx_ = 0, line_ = 0, col_ = 0;
    std::u16string src_, desc_, help_file_, text_;
    ~ScriptErrorObj() { pthread_mutex_destroy(&mu_); }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IScriptError_) {
            AddRef(); *out = static_cast<IScriptError_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Number", 0xc9 }, { "Source", 0xca }, { "Description", 0xcb }, { "HelpFile", 0xcc },
            { "HelpContext", 0xcd }, { "Line", 0xce }, { "Clear", 0xd0 }, { "Text", -517 }, { "Column", -529 },
        };
        return lookup_dispids(kNames, 9, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_Number(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_POINTER; pthread_mutex_lock(&mu_); *v = num_; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Source(BSTR *v) override { if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_POINTER; pthread_mutex_lock(&mu_); std::u16string s = src_; pthread_mutex_unlock(&mu_); *v = alloc_bstr(s); return *v ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI get_Description(BSTR *v) override { if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_POINTER; pthread_mutex_lock(&mu_); std::u16string s = desc_; pthread_mutex_unlock(&mu_); *v = alloc_bstr(s); return *v ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI get_HelpFile(BSTR *v) override { if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_POINTER; pthread_mutex_lock(&mu_); std::u16string s = help_file_; pthread_mutex_unlock(&mu_); *v = alloc_bstr(s); return *v ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI get_HelpContext(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_POINTER; pthread_mutex_lock(&mu_); *v = help_ctx_; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Text(BSTR *v) override { if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_POINTER; pthread_mutex_lock(&mu_); std::u16string s = text_; pthread_mutex_unlock(&mu_); *v = alloc_bstr(s); return *v ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI get_Line(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_POINTER; pthread_mutex_lock(&mu_); *v = line_; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Column(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_POINTER; pthread_mutex_lock(&mu_); *v = col_; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Clear() override { pthread_mutex_lock(&mu_); num_ = help_ctx_ = line_ = col_ = 0; src_.clear(); desc_.clear(); help_file_.clear(); text_.clear(); pthread_mutex_unlock(&mu_); return S_OK; }
};

struct IOleObject_SC_ : IUnknown {
    virtual HRESULT WINAPI SetClientSite(IUnknown *pClientSite) = 0;
    virtual HRESULT WINAPI GetClientSite(IUnknown **ppClientSite) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) = 0;
    virtual HRESULT WINAPI Close(DWORD dwSaveOption) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD, IUnknown *) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD, DWORD, IUnknown **) = 0;
    virtual HRESULT WINAPI InitFromData(IUnknown *, BOOL, DWORD) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD, IUnknown **) = 0;
    virtual HRESULT WINAPI DoVerb(LONG, void *, IUnknown *, LONG, HWND, const void *) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *pClsid) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD, WCHAR **) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD, void *) = 0;
    virtual HRESULT WINAPI Advise(IUnknown *, DWORD *) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD, DWORD *) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *) = 0;
};

struct IPersistStreamInit_SC_ : IPersist_ {
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IUnknown *pStm) = 0;
    virtual HRESULT WINAPI Save(IUnknown *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
};

struct CONTROLINFO_SC_ {
    ULONG cb;
    void *hAccel;
    USHORT cAccel;
    DWORD dwFlags;
};
static_assert(sizeof(CONTROLINFO_SC_) == (TT_64 ? 24 : 16), "CONTROLINFO ABI size");

struct IOleControl_SC_ : IUnknown {
    virtual HRESULT WINAPI GetControlInfo(CONTROLINFO_SC_ *pCI) = 0;
    virtual HRESULT WINAPI OnMnemonic(void *pMsg) = 0;
    virtual HRESULT WINAPI OnAmbientPropertyChange(DISPID dispID) = 0;
    virtual HRESULT WINAPI FreezeEvents(BOOL bFreeze) = 0;
};

struct IConnectionPointContainer_SC_;
struct IConnectionPoint_SC_ : IUnknown {
    virtual HRESULT WINAPI GetConnectionInterface(GUID *pIID) = 0;
    virtual HRESULT WINAPI GetConnectionPointContainer(IConnectionPointContainer_SC_ **ppCPC) = 0;
    virtual HRESULT WINAPI Advise(IUnknown *pUnkSink, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI EnumConnections(void **ppEnum) = 0;
};

struct IConnectionPointContainer_SC_ : IUnknown {
    virtual HRESULT WINAPI EnumConnectionPoints(void **ppEnum) = 0;
    virtual HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_SC_ **ppCP) = 0;
};

struct IQuickActivate_SC_ : IUnknown {
    virtual HRESULT WINAPI QuickActivate(void *pQaContainer, void *pQaControl) = 0;
    virtual HRESULT WINAPI SetContentExtent(const void *pSizel) = 0;
    virtual HRESULT WINAPI GetContentExtent(void *pSizel) = 0;
};

struct POINT_SC_ { LONG x; LONG y; };

struct IViewObjectEx_SC_ : IUnknown {
    /* IViewObject */
    virtual HRESULT WINAPI Draw(DWORD, LONG, void *, void *, HDC, HDC, const void *, const void *, void *, ULONG_PTR) = 0;
    virtual HRESULT WINAPI GetColorSet(DWORD, LONG, void *, void *, HDC, void **) = 0;
    virtual HRESULT WINAPI Freeze(DWORD, LONG, void *, DWORD *) = 0;
    virtual HRESULT WINAPI Unfreeze(DWORD) = 0;
    virtual HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, IUnknown *pAdvSink) = 0;
    virtual HRESULT WINAPI GetAdvise(DWORD *pAspects, DWORD *pAdvf, IUnknown **ppAdvSink) = 0;
    /* IViewObject2 */
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, LONG lindex, void *ptd, void *lpsizel) = 0;
    /* IViewObjectEx */
    virtual HRESULT WINAPI GetRect(DWORD dwAspect, void *pRect) = 0;
    virtual HRESULT WINAPI GetViewStatus(DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI QueryHitPoint(DWORD, const void *, POINT_SC_, LONG, DWORD *) = 0;
    virtual HRESULT WINAPI QueryHitRect(DWORD, const void *, const void *, LONG, DWORD *) = 0;
    virtual HRESULT WINAPI GetNaturalExtent(DWORD, LONG, void *, HDC, void *, void *) = 0;
};

struct IPointerInactive_SC_ : IUnknown {
    virtual HRESULT WINAPI GetActivationPolicy(DWORD *pdwPolicy) = 0;
    virtual HRESULT WINAPI OnInactiveMouseMove(const void *, LONG, LONG, DWORD) = 0;
    virtual HRESULT WINAPI OnInactiveSetCursor(const void *, LONG, LONG, DWORD, BOOL) = 0;
};

class ScriptConnPointObj final : public IConnectionPoint_SC_ {
    LONG refs_ = 1;
    GUID iid_;
    IConnectionPointContainer_SC_ *cpc_;
    ~ScriptConnPointObj() { if (cpc_) cpc_->Release(); }
public:
    ScriptConnPointObj(const GUID &iid, IConnectionPointContainer_SC_ *cpc) : iid_(iid), cpc_(cpc)
    {
        if (cpc_) cpc_->AddRef();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IConnectionPoint_) {
            AddRef(); *out = static_cast<IConnectionPoint_SC_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetConnectionInterface(GUID *pIID) override
    {
        if (!pIID || !tt_mem_writable(pIID, sizeof(GUID))) return E_POINTER;
        *pIID = iid_;
        return S_OK;
    }
    HRESULT WINAPI GetConnectionPointContainer(IConnectionPointContainer_SC_ **ppCPC) override
    {
        if (!ppCPC || !tt_mem_writable(ppCPC, sizeof(void *))) return E_POINTER;
        *ppCPC = cpc_;
        if (cpc_) cpc_->AddRef();
        return S_OK;
    }
    HRESULT WINAPI Advise(IUnknown *pUnkSink, DWORD *pdwCookie) override
    {
        if (!pdwCookie || !tt_mem_writable(pdwCookie, sizeof(DWORD))) return E_POINTER;
        *pdwCookie = 0;
        if (!pUnkSink || !probe_com_ptr(pUnkSink)) return E_POINTER;
        *pdwCookie = 1;
        return S_OK;
    }
    HRESULT WINAPI Unadvise(DWORD) override { return S_OK; }
    HRESULT WINAPI EnumConnections(void **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = nullptr;
        return E_NOTIMPL;
    }
};

class ScriptControlObj final : public IScriptControl_ {
    static HRESULT compute_default_extent(DWORD dwAspect, void *pSizel)
    {
        if (!pSizel || !tt_mem_writable(pSizel, 8)) return E_POINTER;
        if (dwAspect != 1 /* DVASPECT_CONTENT */) return DV_E_DVASPECT_;
        int dpi_x = 96, dpi_y = 96;
        auto get_dc = lookup_fn<HDC (WINAPI *)(HWND)>("user32", "GetDC");
        auto rel_dc = lookup_fn<int (WINAPI *)(HWND, HDC)>("user32", "ReleaseDC");
        auto get_caps = lookup_fn<int (WINAPI *)(HDC, int)>("gdi32", "GetDeviceCaps");
        if (get_dc && rel_dc && get_caps) {
            HDC hdc = get_dc(nullptr);
            if (hdc) {
                int x = get_caps(hdc, 88 /* LOGPIXELSX */);
                int y = get_caps(hdc, 90 /* LOGPIXELSY */);
                if (x > 0) dpi_x = x;
                if (y > 0) dpi_y = y;
                rel_dc(nullptr, hdc);
            }
        }
        LONG sz[2];
        sz[0] = (LONG)((38LL * 2540LL + dpi_x / 2) / dpi_x);
        sz[1] = (LONG)((38LL * 2540LL + dpi_y / 2) / dpi_y);
        memcpy(pSizel, sz, sizeof(sz));
        return S_OK;
    }

    class SafetyTearOff final : public IObjectSafety_ {
        ScriptControlObj *p_;
    public:
        explicit SafetyTearOff(ScriptControlObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *s, DWORD *e) override
        {
            if (!tt_mem_readable(&riid, sizeof(GUID))) return E_INVALIDARG;
            if (!s || !e || !tt_mem_writable(s, sizeof(DWORD)) || !tt_mem_writable(e, sizeof(DWORD))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            *s = 0x3; *e = p_->safety_;
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD m, DWORD e) override
        {
            if (!tt_mem_readable(&riid, sizeof(GUID))) return E_INVALIDARG;
            if (m & ~0xFu) return E_FAIL;
            pthread_mutex_lock(&p_->mu_);
            p_->safety_ = (p_->safety_ & ~m) | (e & m);
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
    };

    class OleObjTearOff final : public IOleObject_SC_ {
        ScriptControlObj *p_;
    public:
        explicit OleObjTearOff(ScriptControlObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI SetClientSite(IUnknown *s) override
        {
            if (s && !probe_com_ptr(s)) return E_INVALIDARG;
            GuestRef<IUnknown> *nr = nullptr;
            if (s) {
                nr = new (std::nothrow) GuestRef<IUnknown>(s);
                if (!nr) return E_OUTOFMEMORY;
                s->AddRef();
            }
            pthread_mutex_lock(&p_->mu_);
            GuestRef<IUnknown> *old = p_->client_site_;
            p_->client_site_ = nr;
            pthread_mutex_unlock(&p_->mu_);
            if (old) old->drop();
            return S_OK;
        }
        HRESULT WINAPI GetClientSite(IUnknown **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            GuestRef<IUnknown> *snap = p_->client_site_;
            if (snap) snap->grab();
            pthread_mutex_unlock(&p_->mu_);
            IUnknown *s = snap ? snap->ptr_ : nullptr;
            if (s) s->AddRef();
            if (snap) snap->drop();
            *pp = s;
            return S_OK;
        }
        HRESULT WINAPI SetHostNames(const WCHAR *, const WCHAR *) override { return S_OK; }
        HRESULT WINAPI Close(DWORD) override { return SetClientSite(nullptr); }
        HRESULT WINAPI SetMoniker(DWORD, IUnknown *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetMoniker(DWORD, DWORD, IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI InitFromData(IUnknown *, BOOL, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI GetClipboardData(DWORD, IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI DoVerb(LONG, void *, IUnknown *, LONG, HWND, const void *) override { return S_OK; }
        HRESULT WINAPI EnumVerbs(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI Update() override { return S_OK; }
        HRESULT WINAPI IsUpToDate() override { return S_OK; }
        HRESULT WINAPI GetUserClassID(GUID *pClsid) override
        {
            if (!pClsid || !tt_mem_writable(pClsid, sizeof(GUID))) return E_POINTER;
            *pClsid = CLSID_ScriptControl_;
            return S_OK;
        }
        HRESULT WINAPI GetUserType(DWORD, WCHAR **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI SetExtent(DWORD dwAspect, void *pSizel) override
        {
            if (!pSizel || !tt_mem_readable(pSizel, 8)) return E_POINTER;
            if (dwAspect != 1 /* DVASPECT_CONTENT */) return DV_E_DVASPECT_;
            return S_OK;
        }
        HRESULT WINAPI GetExtent(DWORD dwAspect, void *pSizel) override { return compute_default_extent(dwAspect, pSizel); }
        HRESULT WINAPI Advise(IUnknown *, DWORD *c) override { if (!c || !tt_mem_writable(c, sizeof(DWORD))) return E_POINTER; *c = 1; return S_OK; }
        HRESULT WINAPI Unadvise(DWORD) override { return S_OK; }
        HRESULT WINAPI EnumAdvise(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetMiscStatus(DWORD, DWORD *pdwStatus) override
        {
            if (!pdwStatus || !tt_mem_writable(pdwStatus, sizeof(DWORD))) return E_POINTER;
            /* OLEMISC_RECOMPOSEONRESIZE | OLEMISC_CANTLINKINSIDE | OLEMISC_INSIDEOUT | OLEMISC_ACTIVATEWHENVISIBLE | OLEMISC_INVISIBLEATRUNTIME | OLEMISC_SETCLIENTSITEFIRST */
            *pdwStatus = 0x20591u;
            return S_OK;
        }
        HRESULT WINAPI SetColorScheme(void *) override { return E_NOTIMPL; }
    };

    class PersistInitTearOff final : public IPersistStreamInit_SC_ {
        ScriptControlObj *p_;
    public:
        explicit PersistInitTearOff(ScriptControlObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClsid) override
        {
            if (!pClsid || !tt_mem_writable(pClsid, sizeof(GUID))) return E_POINTER;
            *pClsid = CLSID_ScriptControl_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(IUnknown *) override { return S_OK; }
        HRESULT WINAPI Save(IUnknown *, BOOL) override { return S_OK; }
        HRESULT WINAPI GetSizeMax(uint64_t *pcb) override { if (pcb && tt_mem_writable(pcb, sizeof(uint64_t))) *pcb = 0; return E_NOTIMPL; }
        HRESULT WINAPI InitNew() override { return S_OK; }
    };

    class OleCtrlTearOff final : public IOleControl_SC_ {
        ScriptControlObj *p_;
    public:
        explicit OleCtrlTearOff(ScriptControlObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetControlInfo(CONTROLINFO_SC_ *pCI) override
        {
            if (!pCI || !tt_mem_writable(pCI, offsetof(CONTROLINFO_SC_, dwFlags))) return E_POINTER;
            pCI->hAccel = nullptr;
            pCI->cAccel = 0;
            /* Windows msscript.ocx leaves pCI->dwFlags untouched (Wine msscript:msscript line 1352) */
            return S_OK;
        }
        HRESULT WINAPI OnMnemonic(void *) override { return E_NOTIMPL; }
        HRESULT WINAPI OnAmbientPropertyChange(DISPID) override { return S_OK; }
        HRESULT WINAPI FreezeEvents(BOOL) override { return S_OK; }
    };

    class ConnPtContTearOff final : public IConnectionPointContainer_SC_ {
        ScriptControlObj *p_;
    public:
        explicit ConnPtContTearOff(ScriptControlObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI EnumConnectionPoints(void **ppEnum) override
        {
            if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
            *ppEnum = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_SC_ **ppCP) override
        {
            if (!ppCP || !tt_mem_writable(ppCP, sizeof(void *))) return E_POINTER;
            *ppCP = nullptr;
            const GUID *g = tt_refiid_ptr(riid);
            if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
            if (*g == IID_IPropertyNotifySink_ || *g == DIID_DScriptControlSource_) {
                *ppCP = new (std::nothrow) ScriptConnPointObj(*g, this);
                return *ppCP ? S_OK : E_OUTOFMEMORY;
            }
            return CONNECT_E_NOCONNECTION_;
        }
    };

    class QuickActTearOff final : public IQuickActivate_SC_ {
        ScriptControlObj *p_;
    public:
        explicit QuickActTearOff(ScriptControlObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI QuickActivate(void *, void *) override { return E_NOTIMPL; }
        HRESULT WINAPI SetContentExtent(const void *sz) override { return sz ? S_OK : E_POINTER; }
        HRESULT WINAPI GetContentExtent(void *sz) override { return compute_default_extent(1, sz); }
    };

    class ViewObjTearOff final : public IViewObjectEx_SC_ {
        ScriptControlObj *p_;
    public:
        explicit ViewObjTearOff(ScriptControlObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI Draw(DWORD, LONG, void *, void *, HDC, HDC, const void *, const void *, void *, ULONG_PTR) override { return S_OK; }
        HRESULT WINAPI GetColorSet(DWORD, LONG, void *, void *, HDC, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI Freeze(DWORD, LONG, void *, DWORD *c) override { if (c && tt_mem_writable(c, sizeof(DWORD))) *c = 0; return E_NOTIMPL; }
        HRESULT WINAPI Unfreeze(DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, IUnknown *pAdvSink) override
        {
            if (aspects != 1 /* DVASPECT_CONTENT */) return DV_E_DVASPECT_;
            if (pAdvSink && !probe_com_ptr(pAdvSink)) return E_INVALIDARG;
            GuestRef<IUnknown> *nr = nullptr;
            if (pAdvSink) {
                nr = new (std::nothrow) GuestRef<IUnknown>(pAdvSink);
                if (!nr) return E_OUTOFMEMORY;
                pAdvSink->AddRef();
            }
            pthread_mutex_lock(&p_->mu_);
            GuestRef<IUnknown> *old = p_->adv_sink_;
            p_->adv_aspects_ = aspects;
            p_->adv_flags_ = advf;
            p_->adv_sink_ = nr;
            pthread_mutex_unlock(&p_->mu_);
            if (old) old->drop();
            return S_OK;
        }
        HRESULT WINAPI GetAdvise(DWORD *pAspects, DWORD *pAdvf, IUnknown **ppAdvSink) override
        {
            if (ppAdvSink && !tt_mem_writable(ppAdvSink, sizeof(void *))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            DWORD asp = p_->adv_aspects_;
            DWORD flg = p_->adv_flags_;
            GuestRef<IUnknown> *snap = ppAdvSink ? p_->adv_sink_ : nullptr;
            if (snap) snap->grab();
            pthread_mutex_unlock(&p_->mu_);
            if (pAspects && tt_mem_writable(pAspects, sizeof(DWORD))) *pAspects = asp;
            if (pAdvf && tt_mem_writable(pAdvf, sizeof(DWORD))) *pAdvf = flg;
            if (ppAdvSink) {
                IUnknown *s = snap ? snap->ptr_ : nullptr;
                if (s) s->AddRef();
                if (snap) snap->drop();
                *ppAdvSink = s;
            }
            return S_OK;
        }
        HRESULT WINAPI GetExtent(DWORD dwAspect, LONG, void *, void *lpsizel) override { return compute_default_extent(dwAspect, lpsizel); }
        HRESULT WINAPI GetRect(DWORD, void *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetViewStatus(DWORD *pdwStatus) override
        {
            if (!pdwStatus || !tt_mem_writable(pdwStatus, sizeof(DWORD))) return E_POINTER;
            *pdwStatus = 1u /* VIEWSTATUS_OPAQUE */;
            return S_OK;
        }
        HRESULT WINAPI QueryHitPoint(DWORD, const void *, POINT_SC_, LONG, DWORD *) override { return E_NOTIMPL; }
        HRESULT WINAPI QueryHitRect(DWORD, const void *, const void *, LONG, DWORD *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetNaturalExtent(DWORD, LONG, void *, HDC, void *, void *) override { return E_NOTIMPL; }
    };

    class PtrInactTearOff final : public IPointerInactive_SC_ {
        ScriptControlObj *p_;
    public:
        explicit PtrInactTearOff(ScriptControlObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetActivationPolicy(DWORD *pdwPolicy) override
        {
            if (!pdwPolicy || !tt_mem_writable(pdwPolicy, sizeof(DWORD))) return E_POINTER;
            *pdwPolicy = 0;
            return S_OK;
        }
        HRESULT WINAPI OnInactiveMouseMove(const void *, LONG, LONG, DWORD) override { return S_OK; }
        HRESULT WINAPI OnInactiveSetCursor(const void *, LONG, LONG, DWORD, BOOL) override { return S_OK; }
    };

    class ScriptControlSiteObj final : public IActiveScriptSite_ {
        struct ServiceProviderTearOff final : public IServiceProvider_ {
            ScriptControlSiteObj *p_;
            explicit ServiceProviderTearOff(ScriptControlSiteObj *p) : p_(p) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return p_->AddRef(); }
            ULONG WINAPI Release() override { return p_->Release(); }
            HRESULT WINAPI QueryService(const GUID &, const GUID &, void **ppv) override
            {
                if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
                *ppv = nullptr;
                return E_NOINTERFACE;
            }
        };
        struct SiteWindowTearOff final : public IActiveScriptSiteWindow_ {
            ScriptControlSiteObj *p_;
            explicit SiteWindowTearOff(ScriptControlSiteObj *p) : p_(p) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return p_->AddRef(); }
            ULONG WINAPI Release() override { return p_->Release(); }
            HRESULT WINAPI GetWindow(HWND *phwnd) override
            {
                if (!phwnd || !tt_mem_writable(phwnd, sizeof(HWND))) return E_POINTER;
                *phwnd = __atomic_load_n(&p_->hwnd_, __ATOMIC_ACQUIRE);
                return S_OK;
            }
            HRESULT WINAPI EnableModeless(BOOL) override { return S_OK; }
        };
        LONG refs_ = 1;
        HWND hwnd_ = nullptr;
        ScriptHostState *host_ = nullptr;
        ServiceProviderTearOff sp_to_{ this };
        SiteWindowTearOff win_to_{ this };
        ~ScriptControlSiteObj() { if (host_) host_->release(); }
    public:
        explicit ScriptControlSiteObj(HWND hwnd, ScriptHostState *host = nullptr)
            : hwnd_(hwnd), host_(host) { if (host_) host_->addref(); }
        void set_hwnd(HWND hwnd) { __atomic_store_n(&hwnd_, hwnd, __ATOMIC_RELEASE); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            HRESULT hr = S_OK;
            const GUID *riid = tt_refiid_ptr(iid);
            if (!probe_qi_args(riid, out, &hr)) return hr;
            if (*riid == IID_IUnknown || *riid == IID_IActiveScriptSite_) {
                AddRef(); *out = static_cast<IActiveScriptSite_ *>(this); return S_OK;
            }
            if (*riid == IID_IServiceProvider_) {
                AddRef(); *out = static_cast<IServiceProvider_ *>(&sp_to_); return S_OK;
            }
            if (*riid == IID_IActiveScriptSiteWindow_) {
                AddRef(); *out = static_cast<IActiveScriptSiteWindow_ *>(&win_to_); return S_OK;
            }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
        HRESULT WINAPI GetLCID(LCID *plcid) override
        {
            if (!plcid || !tt_mem_writable(plcid, sizeof(LCID))) return E_POINTER;
            *plcid = 0x0409;
            return S_OK;
        }
        HRESULT WINAPI GetItemInfo(const WCHAR *pstrName, DWORD dwReturnMask, IUnknown **ppi, ITypeInfo **pti) override
        {
            if (ppi && tt_mem_writable(ppi, sizeof(void *))) *ppi = nullptr;
            if (pti && tt_mem_writable(pti, sizeof(void *))) *pti = nullptr;
            std::u16string nm;
            if (!pstrName || !safe_read_wstr(pstrName, &nm, false) || nm.empty())
                return E_INVALIDARG;
            if (host_) {
                IUnknown *u = host_->find_item(nm);
                if (u) {
                    if ((dwReturnMask & 1u /* SCRIPTINFO_IUNKNOWN */) && ppi && tt_mem_writable(ppi, sizeof(void *))) {
                        *ppi = u;
                    } else {
                        u->Release();
                    }
                    return S_OK;
                }
            }
            return (HRESULT)0x8002802B; /* TYPE_E_ELEMENTNOTFOUND */
        }
        HRESULT WINAPI GetDocVersionString(BSTR *pb) override
        {
            if (pb && tt_mem_writable(pb, sizeof(BSTR))) *pb = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI OnScriptTerminate(const VARIANT *, const EXCEPINFO *) override { return S_OK; }
        HRESULT WINAPI OnStateChange(LONG) override { return E_NOTIMPL; }
        HRESULT WINAPI OnScriptError(IUnknown *) override { return S_OK; }
        HRESULT WINAPI OnEnterScript() override { return S_OK; }
        HRESULT WINAPI OnLeaveScript() override { return S_OK; }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string language_;
    IActiveScript_ *engine_ = nullptr;
    IActiveScriptParse_ *parse_ = nullptr;
    ScriptControlSiteObj *site_ = nullptr;
    LONG state_ = 0; /* Initialized */
    LONG site_hwnd_ = 0;
    LONG timeout_ = 10000;
    VARIANT_BOOL allow_ui_ = VARIANT_TRUE;
    VARIANT_BOOL safe_subset_ = VARIANT_FALSE;
    DWORD safety_ = 0;
    DWORD adv_aspects_ = 1 /* DVASPECT_CONTENT */;
    DWORD adv_flags_ = 0;
    GuestRef<IUnknown> *client_site_ = nullptr;
    GuestRef<IUnknown> *adv_sink_ = nullptr;
    ScriptHostState *host_ = nullptr;
    ScriptModuleCollectionObj *mods_ = nullptr;
    ScriptErrorObj *err_ = nullptr;
    SafetyTearOff safety_to_{ this };
    OleObjTearOff ole_to_{ this };
    PersistInitTearOff persist_to_{ this };
    OleCtrlTearOff ctrl_to_{ this };
    ConnPtContTearOff cpc_to_{ this };
    QuickActTearOff qa_to_{ this };
    ViewObjTearOff view_to_{ this };
    PtrInactTearOff pi_to_{ this };

    void detach_engine()
    {
        IActiveScript_ *eng = nullptr;
        IActiveScriptParse_ *prs = nullptr;
        ScriptControlSiteObj *old_site = nullptr;
        GuestRef<IActiveScript_> *old_he = nullptr;
        GuestRef<IActiveScriptParse_> *old_hp = nullptr;
        std::vector<std::pair<std::u16string, GuestRef<IUnknown> *>> old_items;
        pthread_mutex_lock(&mu_);
        if (host_) {
            host_->exchange_engine(nullptr, nullptr, &old_he, &old_hp);
            host_->take_items(&old_items);
        }
        eng = engine_; engine_ = nullptr;
        prs = parse_; parse_ = nullptr;
        old_site = site_; site_ = nullptr;
        language_.clear();
        pthread_mutex_unlock(&mu_);
        if (host_ && host_->global_procs) host_->global_procs->clear();
        for (auto &kv : old_items) if (kv.second) kv.second->drop();
        if (old_hp) old_hp->drop();
        if (old_he) old_he->drop();
        if (prs) prs->Release();
        if (eng) { eng->Close(); eng->Release(); }
        if (old_site) old_site->Release();
    }

    ~ScriptControlObj()
    {
        detach_engine();
        if (client_site_) client_site_->drop();
        if (adv_sink_) adv_sink_->drop();
        if (mods_) mods_->Release();
        if (err_) err_->Release();
        if (host_) host_->release();
        pthread_mutex_destroy(&mu_);
    }
public:
    ScriptControlObj()
        : host_(new (std::nothrow) ScriptHostState()),
          mods_(new (std::nothrow) ScriptModuleCollectionObj(host_)),
          err_(new (std::nothrow) ScriptErrorObj()) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IScriptControl_) {
            AddRef(); *out = static_cast<IScriptControl_ *>(this); return S_OK;
        }
        if (*riid == IID_IObjectSafety_) {
            AddRef(); *out = static_cast<IObjectSafety_ *>(&safety_to_); return S_OK;
        }
        if (*riid == IID_IOleObject_) {
            AddRef(); *out = static_cast<IOleObject_SC_ *>(&ole_to_); return S_OK;
        }
        if (*riid == IID_IPersist_ || *riid == IID_IPersistStreamInit_) {
            AddRef(); *out = static_cast<IPersistStreamInit_SC_ *>(&persist_to_); return S_OK;
        }
        if (*riid == IID_IOleControl_) {
            AddRef(); *out = static_cast<IOleControl_SC_ *>(&ctrl_to_); return S_OK;
        }
        if (*riid == IID_IConnectionPointContainer_) {
            AddRef(); *out = static_cast<IConnectionPointContainer_SC_ *>(&cpc_to_); return S_OK;
        }
        if (*riid == IID_IQuickActivate_) {
            AddRef(); *out = static_cast<IQuickActivate_SC_ *>(&qa_to_); return S_OK;
        }
        if (*riid == IID_IViewObject_ || *riid == IID_IViewObject2_ || *riid == IID_IViewObjectEx_) {
            AddRef(); *out = static_cast<IViewObjectEx_SC_ *>(&view_to_); return S_OK;
        }
        if (*riid == IID_IPointerInactive_) {
            AddRef(); *out = static_cast<IPointerInactive_SC_ *>(&pi_to_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "Language", 0x5dc }, { "State", 0x5dd }, { "SitehWnd", 0x5de }, { "Timeout", 0x5df },
            { "AllowUI", 0x5e0 }, { "UseSafeSubset", 0x5e1 }, { "Modules", 0x5e2 }, { "Error", 0x5e3 },
            { "CodeObject", 0x3e8 }, { "Procedures", 0x3e9 }, { "AddObject", 0x9c4 }, { "Reset", 0x9c5 },
            { "AddCode", 0x7d0 }, { "Eval", 0x7d1 }, { "ExecuteStatement", 0x7d2 }, { "Run", 0x7d3 },
        };
        return lookup_dispids(kNames, sizeof(kNames) / sizeof(kNames[0]), names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI get_Language(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = language_; pthread_mutex_unlock(&mu_);
        if (s.empty()) { *v = nullptr; return S_OK; }
        *v = alloc_bstr(s);
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_Language(BSTR v) override
    {
        std::u16string s;
        if (!safe_read_wstr(v, &s, true)) return E_INVALIDARG;
        if (s.empty()) {
            detach_engine();
            return S_OK;
        }
        std::u16string canon = s;
        GUID clsid = {};
        if (ascii_ieq_cstr(s, "VBScript")) {
            canon = u"VBScript";
            clsid = CLSID_VBScript_;
        } else if (ascii_ieq_cstr(s, "JScript")) {
            canon = u"JScript";
            clsid = CLSID_JScript_;
        } else {
            auto progid_fn = lookup_fn<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromProgID");
            if (!progid_fn || FAILED(progid_fn(reinterpret_cast<const WCHAR *>(s.c_str()), &clsid)))
                return (HRESULT)0x800A017Cu; /* CTL_E_INVALIDPROPERTYVALUE */
        }
        auto cci = lookup_fn<HRESULT (WINAPI *)(const GUID *, IUnknown *, DWORD, const GUID *, void **)>("ole32", "CoCreateInstance");
        if (!cci) return E_FAIL;
        IActiveScript_ *eng = nullptr;
        HRESULT hr = cci(&clsid, nullptr, 3 /* CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER */, &IID_IActiveScript_, reinterpret_cast<void **>(&eng));
        if (FAILED(hr) || !eng) return (HRESULT)0x800A017Cu;

        bool safe_sub = false;
        HWND site_hwnd = nullptr;
        pthread_mutex_lock(&mu_);
        safe_sub = (safe_subset_ != VARIANT_FALSE);
        site_hwnd = reinterpret_cast<HWND>(static_cast<intptr_t>(site_hwnd_));
        pthread_mutex_unlock(&mu_);
        IObjectSafety_ *os = nullptr;
        if (SUCCEEDED(eng->QueryInterface(IID_IObjectSafety_, reinterpret_cast<void **>(&os))) && os) {
            os->SetInterfaceSafetyOptions(IID_IActiveScriptParse_, 2u /* INTERFACESAFE_FOR_UNTRUSTED_DATA */, safe_sub ? 2u : 0u);
            os->Release();
        }
        auto *site = new (std::nothrow) ScriptControlSiteObj(site_hwnd, host_);
        if (!site) { eng->Close(); eng->Release(); return E_OUTOFMEMORY; }
        hr = eng->SetScriptSite(site);
        if (FAILED(hr)) { site->Release(); eng->Close(); eng->Release(); return hr; }

        IActiveScriptParse_ *prs = nullptr;
        hr = eng->QueryInterface(IID_IActiveScriptParse_, reinterpret_cast<void **>(&prs));
        if (FAILED(hr) || !prs) { site->Release(); eng->Close(); eng->Release(); return hr < 0 ? hr : E_NOINTERFACE; }
        hr = prs->InitNew();
        if (FAILED(hr)) { prs->Release(); site->Release(); eng->Close(); eng->Release(); return hr; }

        GuestRef<IActiveScript_> *new_he = nullptr;
        GuestRef<IActiveScriptParse_> *new_hp = nullptr;
        if (host_) {
            new_he = new (std::nothrow) GuestRef<IActiveScript_>(eng);
            if (new_he) eng->AddRef();
            new_hp = new (std::nothrow) GuestRef<IActiveScriptParse_>(prs);
            if (new_hp) prs->AddRef();
        }
        GuestRef<IActiveScript_> *old_he = nullptr;
        GuestRef<IActiveScriptParse_> *old_hp = nullptr;
        std::vector<std::pair<std::u16string, GuestRef<IUnknown> *>> old_items;
        IActiveScript_ *old_eng = nullptr;
        IActiveScriptParse_ *old_prs = nullptr;
        ScriptControlSiteObj *old_site = nullptr;
        pthread_mutex_lock(&mu_);
        site->set_hwnd(reinterpret_cast<HWND>(static_cast<intptr_t>(site_hwnd_)));
        if (host_) {
            host_->take_items(&old_items);
            host_->exchange_engine(new_he, new_hp, &old_he, &old_hp);
        }
        old_eng = engine_; engine_ = eng;
        old_prs = parse_; parse_ = prs;
        old_site = site_; site_ = site;
        language_ = std::move(canon);
        pthread_mutex_unlock(&mu_);
        if (host_ && host_->global_procs) host_->global_procs->clear();
        for (auto &kv : old_items) if (kv.second) kv.second->drop();
        if (old_hp) old_hp->drop();
        if (old_he) old_he->drop();
        if (old_prs) old_prs->Release();
        if (old_eng) { old_eng->Close(); old_eng->Release(); }
        if (old_site) old_site->Release();
        return S_OK;
    }
    HRESULT WINAPI get_State(LONG *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_); *v = state_; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_State(LONG v) override
    {
        if (v != 0 && v != 1) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); state_ = v; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_SitehWnd(LONG v) override
    {
        pthread_mutex_lock(&mu_);
        site_hwnd_ = v;
        if (site_) site_->set_hwnd(reinterpret_cast<HWND>(static_cast<intptr_t>(v)));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_SitehWnd(LONG *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_); *v = site_hwnd_; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_Timeout(LONG *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&mu_); *v = timeout_; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_Timeout(LONG v) override
    {
        if (v < -1) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); timeout_ = v; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_AllowUI(VARIANT_BOOL *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_); *v = allow_ui_; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_AllowUI(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); allow_ui_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_UseSafeSubset(VARIANT_BOOL *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_); *v = safe_subset_; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_UseSafeSubset(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); safe_subset_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Modules(IScriptModuleCollection_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        pthread_mutex_lock(&mu_);
        bool has_lang = !language_.empty();
        pthread_mutex_unlock(&mu_);
        if (!has_lang) return E_FAIL;
        if (!mods_) return E_OUTOFMEMORY;
        mods_->AddRef();
        *pp = mods_;
        return S_OK;
    }
    HRESULT WINAPI get_Error(IScriptError_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        if (!err_) return E_OUTOFMEMORY;
        err_->AddRef();
        *pp = err_;
        return S_OK;
    }
    HRESULT WINAPI get_CodeObject(IDispatch **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        pthread_mutex_lock(&mu_);
        bool has_lang = !language_.empty();
        pthread_mutex_unlock(&mu_);
        if (!has_lang) return E_FAIL;
        if (host_) {
            IActiveScript_ *eng = host_->get_engine();
            if (eng) {
                if (__atomic_exchange_n(&host_->started, 1, __ATOMIC_ACQ_REL) == 0)
                    (void)eng->SetScriptState(1 /* SCRIPTSTATE_STARTED */);
                HRESULT hr = eng->GetScriptDispatch(nullptr, pp);
                eng->Release();
                return hr;
            }
        }
        auto *obj = new (std::nothrow) EmptyDispatchObj();
        if (!obj) return E_OUTOFMEMORY;
        *pp = obj;
        return S_OK;
    }
    HRESULT WINAPI get_Procedures(IScriptProcedureCollection_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        *pp = nullptr;
        pthread_mutex_lock(&mu_);
        bool has_lang = !language_.empty();
        pthread_mutex_unlock(&mu_);
        if (!has_lang) return E_FAIL;
        auto *col = new (std::nothrow) ScriptProcedureCollectionObj(host_ ? host_->global_procs : nullptr, host_, u"Global");
        if (!col) return E_OUTOFMEMORY;
        *pp = col;
        return S_OK;
    }
    HRESULT WINAPI _AboutBox() override { return S_OK; }
    HRESULT WINAPI AddObject(BSTR Name, IDispatch *Object, VARIANT_BOOL AddMembers) override
    {
        std::u16string nm;
        if (!safe_read_wstr(Name, &nm, false) || nm.empty() || !Object || !probe_com_ptr(Object)) return E_INVALIDARG;
        if (host_) {
            host_->set_item(nm, Object);
            IActiveScript_ *eng = host_->get_engine();
            if (eng) {
                DWORD fl = 0x2u /* SCRIPTITEM_ISVISIBLE */ | 0x4u /* SCRIPTITEM_ISSOURCE */ |
                           (AddMembers ? 0x8u /* SCRIPTITEM_GLOBALMEMBERS */ : 0u);
                (void)eng->AddNamedItem(reinterpret_cast<const WCHAR *>(nm.c_str()), fl);
                eng->Release();
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        if (err_) err_->Clear();
        if (host_) {
            if (host_->global_procs) host_->global_procs->clear();
            __atomic_add_fetch(&host_->reset_gen, 1, __ATOMIC_ACQ_REL);
            __atomic_store_n(&host_->started, 0, __ATOMIC_RELEASE);
            if (IActiveScript_ *eng = host_->get_engine()) {
                (void)eng->SetScriptState(5 /* SCRIPTSTATE_INITIALIZED */);
                eng->Release();
            }
        }
        return S_OK;
    }
    HRESULT WINAPI AddCode(BSTR Code) override
    {
        pthread_mutex_lock(&mu_);
        bool has_lang = !language_.empty();
        pthread_mutex_unlock(&mu_);
        if (!has_lang) return E_FAIL;
        std::u16string c;
        if (!safe_read_wstr(Code, &c, true)) return E_INVALIDARG;
        if (host_) {
            IActiveScriptParse_ *prs = host_->get_parse();
            if (prs) {
                EXCEPINFO ei = {};
                HRESULT hr = prs->ParseScriptText(reinterpret_cast<const WCHAR *>(c.c_str()), nullptr,
                                                  nullptr, nullptr, 0, 1, 0x2 /* SCRIPTTEXT_ISVISIBLE */,
                                                  nullptr, &ei);
                if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
                if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
                if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
                prs->Release();
                if (SUCCEEDED(hr)) {
                    __atomic_add_fetch(&host_->code_gen, 1, __ATOMIC_ACQ_REL);
                    if (host_->global_procs) host_->global_procs->add_from_code(c);
                }
                return hr;
            }
            __atomic_add_fetch(&host_->code_gen, 1, __ATOMIC_ACQ_REL);
            if (host_->global_procs) host_->global_procs->add_from_code(c);
        }
        return S_OK;
    }
    HRESULT WINAPI Eval(BSTR Expression, VARIANT *pvarResult) override
    {
        if (!pvarResult || !tt_mem_writable(pvarResult, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(pvarResult);
        pthread_mutex_lock(&mu_);
        bool has_lang = !language_.empty();
        pthread_mutex_unlock(&mu_);
        if (!has_lang) return E_FAIL;
        std::u16string e;
        if (!safe_read_wstr(Expression, &e, false)) return E_INVALIDARG;
        if (host_) {
            IActiveScriptParse_ *prs = host_->get_parse();
            if (prs) {
                if (IActiveScript_ *eng = host_->get_engine()) {
                    if (__atomic_exchange_n(&host_->started, 1, __ATOMIC_ACQ_REL) == 0)
                        (void)eng->SetScriptState(1 /* SCRIPTSTATE_STARTED */);
                    eng->Release();
                }
                EXCEPINFO ei = {};
                HRESULT hr = prs->ParseScriptText(reinterpret_cast<const WCHAR *>(e.c_str()), nullptr,
                                                  nullptr, nullptr, 0, 1, 0x20 /* SCRIPTTEXT_ISEXPRESSION */,
                                                  pvarResult, &ei);
                if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
                if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
                if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
                prs->Release();
                return hr;
            }
        }
        eval_simple_expr(e, pvarResult);
        return S_OK;
    }
    HRESULT WINAPI ExecuteStatement(BSTR Statement) override
    {
        pthread_mutex_lock(&mu_);
        bool has_lang = !language_.empty();
        pthread_mutex_unlock(&mu_);
        if (!has_lang) return E_FAIL;
        std::u16string s;
        if (!safe_read_wstr(Statement, &s, true)) return E_INVALIDARG;
        if (host_) {
            IActiveScriptParse_ *prs = host_->get_parse();
            if (prs) {
                if (IActiveScript_ *eng = host_->get_engine()) {
                    if (__atomic_exchange_n(&host_->started, 1, __ATOMIC_ACQ_REL) == 0)
                        (void)eng->SetScriptState(1 /* SCRIPTSTATE_STARTED */);
                    eng->Release();
                }
                EXCEPINFO ei = {};
                HRESULT hr = prs->ParseScriptText(reinterpret_cast<const WCHAR *>(s.c_str()), nullptr,
                                                  nullptr, nullptr, 0, 1, 0, nullptr, &ei);
                if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
                if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
                if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
                prs->Release();
                return hr;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Run(BSTR ProcedureName, SAFEARRAY **Parameters, VARIANT *pvarResult) override
    {
        if (pvarResult) {
            if (!tt_mem_writable(pvarResult, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(pvarResult);
        }
        pthread_mutex_lock(&mu_);
        bool has_lang = !language_.empty();
        pthread_mutex_unlock(&mu_);
        if (!has_lang) return E_FAIL;
        if (!Parameters || !tt_mem_readable(Parameters, sizeof(SAFEARRAY *)) || !*Parameters ||
            !tt_mem_readable(*Parameters, sizeof(SAFEARRAY)))
            return E_POINTER;
        std::u16string pn;
        if (!safe_read_wstr(ProcedureName, &pn, false) || pn.empty()) return E_INVALIDARG;
        std::vector<VARIANT> rev_args;
        auto sagd = lookup_fn<UINT (WINAPI *)(SAFEARRAY *)>("oleaut32", "SafeArrayGetDim");
        auto saglb = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *)>("oleaut32", "SafeArrayGetLBound");
        auto sagub = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, UINT, LONG *)>("oleaut32", "SafeArrayGetUBound");
        auto sage = lookup_fn<HRESULT (WINAPI *)(SAFEARRAY *, LONG *, void *)>("oleaut32", "SafeArrayGetElement");
        if (sagd && sagd(*Parameters) != 1) return DISP_E_BADINDEX_;
        if (!script_sa_is_variant(*Parameters, 1)) return (HRESULT)0x80020005 /* DISP_E_TYPEMISMATCH */;
        if (saglb && sagub && sage) {
            LONG lb = 0, ub = -1;
            if (SUCCEEDED(saglb(*Parameters, 1, &lb)) && SUCCEEDED(sagub(*Parameters, 1, &ub)) && ub >= lb) {
                if ((int64_t)ub - (int64_t)lb >= 256) return E_INVALIDARG;
                for (int64_t k = ub; k >= lb; k--) {
                    LONG idx = (LONG)k;
                    VARIANT v; tt_VariantInit(&v);
                    if (SUCCEEDED(sage(*Parameters, &idx, &v))) rev_args.push_back(v);
                    else tt_VariantClear(&v);
                }
            }
        }
        HRESULT hr = S_OK;
        if (host_) {
            IActiveScript_ *eng = host_->get_engine();
            if (eng) {
                if (__atomic_exchange_n(&host_->started, 1, __ATOMIC_ACQ_REL) == 0)
                    (void)eng->SetScriptState(1 /* SCRIPTSTATE_STARTED */);
                IDispatch *disp = nullptr;
                hr = eng->GetScriptDispatch(nullptr, &disp);
                eng->Release();
                if (SUCCEEDED(hr) && disp) {
                    WCHAR *wn = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(pn.c_str()));
                    DISPID id = -1;
                    hr = disp->GetIDsOfNames(IID_NULL_, &wn, 1, 0, &id);
                    if (SUCCEEDED(hr)) {
                        DISPPARAMS dp = {};
                        dp.rgvarg = rev_args.empty() ? nullptr : rev_args.data();
                        dp.cArgs = (UINT)rev_args.size();
                        hr = disp->Invoke(id, IID_NULL_, 0, DISPATCH_METHOD_, &dp, pvarResult, nullptr, nullptr);
                    }
                    disp->Release();
                }
            }
        }
        for (auto &v : rev_args) tt_VariantClear(&v);
        return hr;
    }
};

/* ================================================================== 5. msxml3 (13) & msxml6 (6) */

struct ISAXAttributes_ : IUnknown {
    virtual HRESULT WINAPI getLength(int32_t *length) = 0;
    virtual HRESULT WINAPI getURI(int32_t nIndex, const WCHAR **pUrl, int32_t *pUriSize) = 0;
    virtual HRESULT WINAPI getLocalName(int32_t nIndex, const WCHAR **pLocalName, int32_t *pLocalNameLength) = 0;
    virtual HRESULT WINAPI getQName(int32_t nIndex, const WCHAR **pQName, int32_t *pQNameLength) = 0;
    virtual HRESULT WINAPI getName(int32_t nIndex, const WCHAR **pUri, int32_t *pUriLength,
                                   const WCHAR **pLocalName, int32_t *pLocalNameSize,
                                   const WCHAR **pQName, int32_t *pQNameLength) = 0;
    virtual HRESULT WINAPI getIndexFromName(const WCHAR *pUri, int32_t cUriLength,
                                            const WCHAR *pLocalName, int32_t cLocalNameLength, int32_t *index) = 0;
    virtual HRESULT WINAPI getIndexFromQName(const WCHAR *pQName, int32_t nQNameLength, int32_t *index) = 0;
    virtual HRESULT WINAPI getType(int32_t nIndex, const WCHAR **pType, int32_t *pTypeLength) = 0;
    virtual HRESULT WINAPI getTypeFromName(const WCHAR *pUri, int32_t nUri, const WCHAR *pLocalName, int32_t nLocalName,
                                           const WCHAR **pType, int32_t *nType) = 0;
    virtual HRESULT WINAPI getTypeFromQName(const WCHAR *pQName, int32_t nQName, const WCHAR **pType, int32_t *nType) = 0;
    virtual HRESULT WINAPI getValue(int32_t nIndex, const WCHAR **pValue, int32_t *nValue) = 0;
    virtual HRESULT WINAPI getValueFromName(const WCHAR *pUri, int32_t nUri, const WCHAR *pLocalName, int32_t nLocalName,
                                            const WCHAR **pValue, int32_t *nValue) = 0;
    virtual HRESULT WINAPI getValueFromQName(const WCHAR *pQName, int32_t nQName, const WCHAR **pValue, int32_t *nValue) = 0;
};

struct IMXAttributes_ : IDispatch {
    virtual HRESULT WINAPI addAttribute(BSTR uri, BSTR localName, BSTR QName, BSTR type, BSTR value) = 0;
    virtual HRESULT WINAPI addAttributeFromIndex(VARIANT atts, int32_t index) = 0;
    virtual HRESULT WINAPI clear() = 0;
    virtual HRESULT WINAPI removeAttribute(int32_t index) = 0;
    virtual HRESULT WINAPI setAttribute(int32_t index, BSTR uri, BSTR localName, BSTR QName, BSTR type, BSTR value) = 0;
    virtual HRESULT WINAPI setAttributes(VARIANT atts) = 0;
    virtual HRESULT WINAPI setLocalName(int32_t index, BSTR localName) = 0;
    virtual HRESULT WINAPI setQName(int32_t index, BSTR QName) = 0;
    virtual HRESULT WINAPI setType(int32_t index, BSTR type) = 0;
    virtual HRESULT WINAPI setURI(int32_t index, BSTR uri) = 0;
    virtual HRESULT WINAPI setValue(int32_t index, BSTR value) = 0;
};

struct ISAXContentHandler_ : IUnknown {
    virtual HRESULT WINAPI putDocumentLocator(IUnknown *pLocator) = 0;
    virtual HRESULT WINAPI startDocument() = 0;
    virtual HRESULT WINAPI endDocument() = 0;
    virtual HRESULT WINAPI startPrefixMapping(const WCHAR *pPrefix, int32_t nPrefix, const WCHAR *pUri, int32_t nUri) = 0;
    virtual HRESULT WINAPI endPrefixMapping(const WCHAR *pPrefix, int32_t nPrefix) = 0;
    virtual HRESULT WINAPI startElement(const WCHAR *pNamespaceUri, int32_t nNamespaceUri,
                                        const WCHAR *pLocalName, int32_t nLocalName,
                                        const WCHAR *pQName, int32_t nQName, ISAXAttributes_ *pAttr) = 0;
    virtual HRESULT WINAPI endElement(const WCHAR *pNamespaceUri, int32_t nNamespaceUri,
                                      const WCHAR *pLocalName, int32_t nLocalName,
                                      const WCHAR *pQName, int32_t nQName) = 0;
    virtual HRESULT WINAPI characters(const WCHAR *pChars, int32_t nChars) = 0;
    virtual HRESULT WINAPI ignorableWhitespace(const WCHAR *pChars, int32_t nChars) = 0;
    virtual HRESULT WINAPI processingInstruction(const WCHAR *pTarget, int32_t nTarget, const WCHAR *pData, int32_t nData) = 0;
    virtual HRESULT WINAPI skippedEntity(const WCHAR *pName, int32_t nName) = 0;
};

struct ISAXErrorHandler_ : IUnknown {
    virtual HRESULT WINAPI error(IUnknown *pLocator, const WCHAR *pwchErrorMessage, HRESULT hrErrorCode) = 0;
    virtual HRESULT WINAPI fatalError(IUnknown *pLocator, const WCHAR *pwchErrorMessage, HRESULT hrErrorCode) = 0;
    virtual HRESULT WINAPI ignorableWarning(IUnknown *pLocator, const WCHAR *pwchErrorMessage, HRESULT hrErrorCode) = 0;
};

struct ISAXXMLReader_ : IUnknown {
    virtual HRESULT WINAPI getFeature(const WCHAR *pFeature, VARIANT_BOOL *pValue) = 0;
    virtual HRESULT WINAPI putFeature(const WCHAR *pFeature, VARIANT_BOOL vfValue) = 0;
    virtual HRESULT WINAPI getProperty(const WCHAR *pProp, VARIANT *pValue) = 0;
    virtual HRESULT WINAPI putProperty(const WCHAR *pProp, VARIANT value) = 0;
    virtual HRESULT WINAPI getEntityResolver(IUnknown **ppEntityResolver) = 0;
    virtual HRESULT WINAPI putEntityResolver(IUnknown *pEntityResolver) = 0;
    virtual HRESULT WINAPI getContentHandler(ISAXContentHandler_ **pContentHandler) = 0;
    virtual HRESULT WINAPI putContentHandler(ISAXContentHandler_ *contentHandler) = 0;
    virtual HRESULT WINAPI getDTDHandler(IUnknown **pDTDHandler) = 0;
    virtual HRESULT WINAPI putDTDHandler(IUnknown *pDTDHandler) = 0;
    virtual HRESULT WINAPI getErrorHandler(ISAXErrorHandler_ **pErrorHandler) = 0;
    virtual HRESULT WINAPI putErrorHandler(ISAXErrorHandler_ *errorHandler) = 0;
    virtual HRESULT WINAPI getBaseURL(const WCHAR **pBaseUrl) = 0;
    virtual HRESULT WINAPI putBaseURL(const WCHAR *pBaseUrl) = 0;
    virtual HRESULT WINAPI getSecureBaseURL(const WCHAR **pSecureBaseUrl) = 0;
    virtual HRESULT WINAPI putSecureBaseURL(const WCHAR *secureBaseUrl) = 0;
    virtual HRESULT WINAPI parse(VARIANT varInput) = 0;
    virtual HRESULT WINAPI parseURL(const WCHAR *url) = 0;
};

struct IMXReaderControl_ : IDispatch {
    virtual HRESULT WINAPI abort() = 0;
    virtual HRESULT WINAPI resume() = 0;
    virtual HRESULT WINAPI suspend() = 0;
};

struct IMXWriter_ : IDispatch {
    virtual HRESULT WINAPI put_output(VARIANT Destination) = 0;
    virtual HRESULT WINAPI get_output(VARIANT *Destination) = 0;
    virtual HRESULT WINAPI put_encoding(BSTR encoding) = 0;
    virtual HRESULT WINAPI get_encoding(BSTR *encoding) = 0;
    virtual HRESULT WINAPI put_byteOrderMark(VARIANT_BOOL writeByteOrderMark) = 0;
    virtual HRESULT WINAPI get_byteOrderMark(VARIANT_BOOL *writeByteOrderMark) = 0;
    virtual HRESULT WINAPI put_indent(VARIANT_BOOL indentMode) = 0;
    virtual HRESULT WINAPI get_indent(VARIANT_BOOL *indentMode) = 0;
    virtual HRESULT WINAPI put_standalone(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_standalone(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_omitXMLDeclaration(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_omitXMLDeclaration(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI put_version(BSTR version) = 0;
    virtual HRESULT WINAPI get_version(BSTR *version) = 0;
    virtual HRESULT WINAPI put_disableOutputEscaping(VARIANT_BOOL value) = 0;
    virtual HRESULT WINAPI get_disableOutputEscaping(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI flush() = 0;
};

struct IMXNamespaceManager_ : IUnknown {
    virtual HRESULT WINAPI putAllowOverride(VARIANT_BOOL fOverride) = 0;
    virtual HRESULT WINAPI getAllowOverride(VARIANT_BOOL *fOverride) = 0;
    virtual HRESULT WINAPI reset() = 0;
    virtual HRESULT WINAPI pushContext() = 0;
    virtual HRESULT WINAPI pushNodeContext(IUnknown *contextNode, VARIANT_BOOL fDeep) = 0;
    virtual HRESULT WINAPI popContext() = 0;
    virtual HRESULT WINAPI declarePrefix(const WCHAR *prefix, const WCHAR *namespaceURI) = 0;
    virtual HRESULT WINAPI getDeclaredPrefix(LONG nIndex, WCHAR *pwchPrefix, int32_t *pcchPrefix) = 0;
    virtual HRESULT WINAPI getPrefix(const WCHAR *pwszNamespaceURI, LONG nIndex, WCHAR *pwchPrefix, int32_t *pcchPrefix) = 0;
    virtual HRESULT WINAPI getURI(const WCHAR *pwchPrefix, IUnknown *pContextNode, WCHAR *pwchUri, int32_t *pcchUri) = 0;
};

struct IVBMXNamespaceManager_ : IDispatch {
    virtual HRESULT WINAPI put_allowOverride(VARIANT_BOOL fOverride) = 0;
    virtual HRESULT WINAPI get_allowOverride(VARIANT_BOOL *fOverride) = 0;
    virtual HRESULT WINAPI reset() = 0;
    virtual HRESULT WINAPI pushContext() = 0;
    virtual HRESULT WINAPI pushNodeContext(IUnknown *contextNode, VARIANT_BOOL fDeep) = 0;
    virtual HRESULT WINAPI popContext() = 0;
    virtual HRESULT WINAPI declarePrefix(BSTR prefix, BSTR namespaceURI) = 0;
    virtual HRESULT WINAPI getDeclaredPrefixes(IDispatch **prefixes) = 0;
    virtual HRESULT WINAPI getPrefixes(BSTR namespaceURI, IDispatch **prefixes) = 0;
    virtual HRESULT WINAPI getURI(BSTR prefix, VARIANT *uri) = 0;
    virtual HRESULT WINAPI getURIFromNode(BSTR strPrefix, IUnknown *contextNode, VARIANT *uri) = 0;
};

struct IXMLNodeSource_ : IUnknown {
    virtual HRESULT WINAPI SetFactory(IUnknown *pNodeFactory) = 0;
    virtual HRESULT WINAPI GetFactory(IUnknown **ppNodeFactory) = 0;
    virtual HRESULT WINAPI Abort(BSTR bstrErrorInfo) = 0;
    virtual ULONG WINAPI GetLineNumber() = 0;
    virtual ULONG WINAPI GetLinePosition() = 0;
    virtual ULONG WINAPI GetAbsolutePosition() = 0;
    virtual HRESULT WINAPI GetLineBuffer(const WCHAR **ppBuf, ULONG *Len, ULONG *StartPos) = 0;
    virtual HRESULT WINAPI GetLastError() = 0;
    virtual HRESULT WINAPI GetErrorInfo(BSTR *pErrorInfo) = 0;
    virtual ULONG WINAPI GetFlags() = 0;
    virtual HRESULT WINAPI GetURL(const WCHAR **ppBuf) = 0;
};

struct IXMLParser_ : IXMLNodeSource_ {
    virtual HRESULT WINAPI SetURL(const WCHAR *pszBaseUrl, const WCHAR *pszRelativeUrl, BOOL fAsync) = 0;
    virtual HRESULT WINAPI Load(BOOL fFullyAvailable, IUnknown *pimkName, IUnknown *pibc, DWORD grfMode) = 0;
    virtual HRESULT WINAPI SetInput(IUnknown *pStm) = 0;
    virtual HRESULT WINAPI PushData(const char *pData, ULONG ulChars, BOOL fLastBuffer) = 0;
    virtual HRESULT WINAPI LoadDTD(const WCHAR *pszBaseUrl, const WCHAR *pszRelativeUrl) = 0;
    virtual HRESULT WINAPI LoadEntity(const WCHAR *pszBaseUrl, const WCHAR *pszRelativeUrl, BOOL fpe) = 0;
    virtual HRESULT WINAPI ParseEntity(const WCHAR *pwcText, ULONG ulLen, BOOL fpe) = 0;
    virtual HRESULT WINAPI ExpandEntity(const WCHAR *pwcText, ULONG ulLen) = 0;
    virtual HRESULT WINAPI SetRoot(void *pRoot) = 0;
    virtual HRESULT WINAPI GetRoot(void **ppRoot) = 0;
    virtual HRESULT WINAPI Run(LONG lChars) = 0;
    virtual HRESULT WINAPI GetParserState() = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI SetFlags(ULONG iFlags) = 0;
    virtual HRESULT WINAPI SetSecureBaseURL(const WCHAR *pszBaseUrl) = 0;
    virtual HRESULT WINAPI GetSecureBaseURL(const WCHAR **ppwcBuf) = 0;
};

struct IXMLHTTPRequest2_ : IUnknown {
    virtual HRESULT WINAPI Open(const WCHAR *method, const WCHAR *url, IUnknown *callback,
                                const WCHAR *username, const WCHAR *password,
                                const WCHAR *proxyuser, const WCHAR *proxypassword) = 0;
    virtual HRESULT WINAPI Send(ISequentialStream_ *body, ULONGLONG length) = 0;
    virtual HRESULT WINAPI Abort() = 0;
    virtual HRESULT WINAPI SetCookie(const void *cookie, DWORD *state) = 0;
    virtual HRESULT WINAPI SetCustomResponseStream(ISequentialStream_ *stream) = 0;
    virtual HRESULT WINAPI SetProperty(DWORD property, ULONGLONG value) = 0;
    virtual HRESULT WINAPI SetRequestHeader(const WCHAR *header, const WCHAR *value) = 0;
    virtual HRESULT WINAPI GetAllResponseHeaders(WCHAR **headers) = 0;
    virtual HRESULT WINAPI GetCookie(const WCHAR *url, const WCHAR *name, DWORD flags, ULONG *cookies_cnt, void **cookies) = 0;
    virtual HRESULT WINAPI GetResponseHeader(const WCHAR *header, WCHAR **value) = 0;
};

struct IXMLHTTPRequest3_ : IXMLHTTPRequest2_ {
    virtual HRESULT WINAPI SetClientCertificate(DWORD count, const BYTE *hashes, const WCHAR *pin) = 0;
};

/* --- Shared inline IDispatchEx tear-off for SAX/MX objects --- */

template <class Owner> class SaxDispExTearOff final : public IDispatchEx_ {
    Owner *p_;
public:
    explicit SaxDispExTearOff(Owner *p) : p_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return p_->AddRef(); }
    ULONG WINAPI Release() override { return p_->Release(); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **ti) override { return p_->GetTypeInfo(i, l, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *ids) override { return p_->GetIDsOfNames(r, n, c, l, ids); }
    HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override
    {
        return p_->Invoke(id, r, l, f, dp, res, ei, ae);
    }
    HRESULT WINAPI GetDispID(BSTR name, DWORD, DISPID *pid) override
    {
        if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
        *pid = -1;
        if (!name) return E_INVALIDARG;
        WCHAR *nm = name;
        return p_->GetIDsOfNames(IID_NULL_, &nm, 1, 0, pid);
    }
    HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, IServiceProvider_ *) override
    {
        return p_->Invoke(id, IID_NULL_, l, f, dp, res, ei, nullptr);
    }
    HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return E_NOTIMPL; }
    HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetMemberName(DISPID, BSTR *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetNameSpaceParent(IUnknown **) override { return E_NOTIMPL; }
};

/* --- SAXAttributes (IMXAttributes + tear-off ISAXAttributes) --- */

class SAXAttributesObj final : public IMXAttributes_ {
    struct Attr {
        std::u16string uri, local, qname, type, value;
    };

    class SaxTearOff final : public ISAXAttributes_ {
        SAXAttributesObj *p_;
    public:
        explicit SaxTearOff(SAXAttributesObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }

        HRESULT WINAPI getLength(int32_t *length) override
        {
            if (!length || !tt_mem_writable(length, sizeof(int32_t))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            *length = (int32_t)p_->attrs_.size();
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI getURI(int32_t i, const WCHAR **pUrl, int32_t *pSize) override
        {
            if (!pUrl || !pSize || !tt_mem_writable(pUrl, sizeof(void *)) || !tt_mem_writable(pSize, sizeof(int32_t))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            if (i < 0 || (size_t)i >= p_->attrs_.size()) { pthread_mutex_unlock(&p_->mu_); return E_INVALIDARG; }
            const auto &s = p_->attrs_[(size_t)i].uri;
            *pUrl = reinterpret_cast<const WCHAR *>(s.c_str());
            *pSize = (int32_t)s.size();
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI getLocalName(int32_t i, const WCHAR **pLn, int32_t *pSize) override
        {
            if (!pLn || !pSize || !tt_mem_writable(pLn, sizeof(void *)) || !tt_mem_writable(pSize, sizeof(int32_t))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            if (i < 0 || (size_t)i >= p_->attrs_.size()) { pthread_mutex_unlock(&p_->mu_); return E_INVALIDARG; }
            const auto &s = p_->attrs_[(size_t)i].local;
            *pLn = reinterpret_cast<const WCHAR *>(s.c_str());
            *pSize = (int32_t)s.size();
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI getQName(int32_t i, const WCHAR **pQn, int32_t *pSize) override
        {
            if (!pQn || !pSize || !tt_mem_writable(pQn, sizeof(void *)) || !tt_mem_writable(pSize, sizeof(int32_t))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            if (i < 0 || (size_t)i >= p_->attrs_.size()) { pthread_mutex_unlock(&p_->mu_); return E_INVALIDARG; }
            const auto &s = p_->attrs_[(size_t)i].qname;
            *pQn = reinterpret_cast<const WCHAR *>(s.c_str());
            *pSize = (int32_t)s.size();
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI getName(int32_t i, const WCHAR **pUri, int32_t *pUriLen,
                               const WCHAR **pLn, int32_t *pLnLen, const WCHAR **pQn, int32_t *pQnLen) override
        {
            if (pUri && !tt_mem_writable(pUri, sizeof(void *))) return E_POINTER;
            if (pUriLen && !tt_mem_writable(pUriLen, sizeof(int32_t))) return E_POINTER;
            if (pLn && !tt_mem_writable(pLn, sizeof(void *))) return E_POINTER;
            if (pLnLen && !tt_mem_writable(pLnLen, sizeof(int32_t))) return E_POINTER;
            if (pQn && !tt_mem_writable(pQn, sizeof(void *))) return E_POINTER;
            if (pQnLen && !tt_mem_writable(pQnLen, sizeof(int32_t))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            if (i < 0 || (size_t)i >= p_->attrs_.size()) { pthread_mutex_unlock(&p_->mu_); return E_INVALIDARG; }
            const Attr &a = p_->attrs_[(size_t)i];
            if (pUri) *pUri = reinterpret_cast<const WCHAR *>(a.uri.c_str());
            if (pUriLen) *pUriLen = (int32_t)a.uri.size();
            if (pLn) *pLn = reinterpret_cast<const WCHAR *>(a.local.c_str());
            if (pLnLen) *pLnLen = (int32_t)a.local.size();
            if (pQn) *pQn = reinterpret_cast<const WCHAR *>(a.qname.c_str());
            if (pQnLen) *pQnLen = (int32_t)a.qname.size();
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI getIndexFromName(const WCHAR *pUri, int32_t cUri, const WCHAR *pLn, int32_t cLn, int32_t *index) override
        {
            if (!index || !tt_mem_writable(index, sizeof(int32_t))) return E_POINTER;
            std::u16string u, l;
            if (!safe_read_wstr_len(pUri, cUri, &u) || !safe_read_wstr_len(pLn, cLn, &l)) return E_INVALIDARG;
            pthread_mutex_lock(&p_->mu_);
            for (size_t i = 0; i < p_->attrs_.size(); i++) {
                if (p_->attrs_[i].uri == u && p_->attrs_[i].local == l) { *index = (int32_t)i; pthread_mutex_unlock(&p_->mu_); return S_OK; }
            }
            pthread_mutex_unlock(&p_->mu_);
            return E_INVALIDARG;
        }
        HRESULT WINAPI getIndexFromQName(const WCHAR *pQn, int32_t nQn, int32_t *index) override
        {
            if (!index || !tt_mem_writable(index, sizeof(int32_t))) return E_POINTER;
            std::u16string q;
            if (!safe_read_wstr_len(pQn, nQn, &q)) return E_INVALIDARG;
            pthread_mutex_lock(&p_->mu_);
            for (size_t i = 0; i < p_->attrs_.size(); i++) {
                if (p_->attrs_[i].qname == q) { *index = (int32_t)i; pthread_mutex_unlock(&p_->mu_); return S_OK; }
            }
            pthread_mutex_unlock(&p_->mu_);
            return E_INVALIDARG;
        }
        HRESULT WINAPI getType(int32_t i, const WCHAR **pType, int32_t *pSize) override
        {
            if (!pType || !pSize || !tt_mem_writable(pType, sizeof(void *)) || !tt_mem_writable(pSize, sizeof(int32_t))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            if (i < 0 || (size_t)i >= p_->attrs_.size()) { pthread_mutex_unlock(&p_->mu_); return E_INVALIDARG; }
            const auto &s = p_->attrs_[(size_t)i].type;
            *pType = reinterpret_cast<const WCHAR *>(s.c_str());
            *pSize = (int32_t)s.size();
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI getTypeFromName(const WCHAR *pUri, int32_t nUri, const WCHAR *pLn, int32_t nLn,
                                       const WCHAR **pType, int32_t *nType) override
        {
            if (!pType || !nType || !tt_mem_writable(pType, sizeof(void *)) || !tt_mem_writable(nType, sizeof(int32_t))) return E_POINTER;
            int32_t idx = -1;
            HRESULT hr = getIndexFromName(pUri, nUri, pLn, nLn, &idx);
            return hr < 0 ? hr : getType(idx, pType, nType);
        }
        HRESULT WINAPI getTypeFromQName(const WCHAR *pQn, int32_t nQn, const WCHAR **pType, int32_t *nType) override
        {
            if (!pType || !nType || !tt_mem_writable(pType, sizeof(void *)) || !tt_mem_writable(nType, sizeof(int32_t))) return E_POINTER;
            int32_t idx = -1;
            HRESULT hr = getIndexFromQName(pQn, nQn, &idx);
            return hr < 0 ? hr : getType(idx, pType, nType);
        }
        HRESULT WINAPI getValue(int32_t i, const WCHAR **pVal, int32_t *nVal) override
        {
            if (!pVal || !nVal || !tt_mem_writable(pVal, sizeof(void *)) || !tt_mem_writable(nVal, sizeof(int32_t))) return E_POINTER;
            pthread_mutex_lock(&p_->mu_);
            if (i < 0 || (size_t)i >= p_->attrs_.size()) { pthread_mutex_unlock(&p_->mu_); return E_INVALIDARG; }
            const auto &s = p_->attrs_[(size_t)i].value;
            *pVal = reinterpret_cast<const WCHAR *>(s.c_str());
            *nVal = (int32_t)s.size();
            pthread_mutex_unlock(&p_->mu_);
            return S_OK;
        }
        HRESULT WINAPI getValueFromName(const WCHAR *pUri, int32_t nUri, const WCHAR *pLn, int32_t nLn,
                                        const WCHAR **pVal, int32_t *nVal) override
        {
            if (!pVal || !nVal || !tt_mem_writable(pVal, sizeof(void *)) || !tt_mem_writable(nVal, sizeof(int32_t))) return E_POINTER;
            int32_t idx = -1;
            HRESULT hr = getIndexFromName(pUri, nUri, pLn, nLn, &idx);
            return hr < 0 ? hr : getValue(idx, pVal, nVal);
        }
        HRESULT WINAPI getValueFromQName(const WCHAR *pQn, int32_t nQn, const WCHAR **pVal, int32_t *nVal) override
        {
            if (!pVal || !nVal || !tt_mem_writable(pVal, sizeof(void *)) || !tt_mem_writable(nVal, sizeof(int32_t))) return E_POINTER;
            int32_t idx = -1;
            HRESULT hr = getIndexFromQName(pQn, nQn, &idx);
            return hr < 0 ? hr : getValue(idx, pVal, nVal);
        }
    };

    LONG refs_ = 1;
    bool reader_owned_ = false;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Attr> attrs_;
    SaxTearOff sax_{ this };
    SaxDispExTearOff<SAXAttributesObj> dispex_{ this };
    ~SAXAttributesObj() { pthread_mutex_destroy(&mu_); }

public:
    explicit SAXAttributesObj(bool reader_owned = false) : reader_owned_(reader_owned) {}
    ISAXAttributes_ *sax_iface() { return &sax_; }
    void push_attr(std::u16string uri, std::u16string local, std::u16string qname, std::u16string type, std::u16string value)
    {
        pthread_mutex_lock(&mu_);
        attrs_.push_back({ std::move(uri), std::move(local), std::move(qname), std::move(type), std::move(value) });
        pthread_mutex_unlock(&mu_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (reader_owned_) {
            if (*riid == IID_IUnknown || *riid == IID_ISAXAttributes_) {
                AddRef(); *out = static_cast<ISAXAttributes_ *>(&sax_); return S_OK;
            }
            return E_NOINTERFACE;
        }
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IMXAttributes_) {
            AddRef(); *out = static_cast<IMXAttributes_ *>(this); return S_OK;
        }
        if (*riid == IID_IDispatchEx_) {
            AddRef(); *out = static_cast<IDispatchEx_ *>(&dispex_); return S_OK;
        }
        if (*riid == IID_ISAXAttributes_) {
            AddRef(); *out = static_cast<ISAXAttributes_ *>(&sax_); return S_OK;
        }
        return tt_p2_web_create_vbsax_attributes(this, *riid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        return lookup_dispids(nullptr, 0, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI addAttribute(BSTR uri, BSTR localName, BSTR QName, BSTR type, BSTR value) override
    {
        Attr a;
        if (!safe_read_wstr(uri, &a.uri, false) || !safe_read_wstr(localName, &a.local, false) ||
            !safe_read_wstr(QName, &a.qname, false) || !safe_read_wstr(type, &a.type, false) ||
            !safe_read_wstr(value, &a.value, false)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        attrs_.push_back(std::move(a));
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI addAttributeFromIndex(VARIANT, int32_t) override { return E_NOTIMPL; }
    HRESULT WINAPI clear() override { pthread_mutex_lock(&mu_); attrs_.clear(); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI removeAttribute(int32_t index) override
    {
        pthread_mutex_lock(&mu_);
        if (index < 0 || (size_t)index >= attrs_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        attrs_.erase(attrs_.begin() + index);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI setAttribute(int32_t index, BSTR uri, BSTR localName, BSTR QName, BSTR type, BSTR value) override
    {
        Attr a;
        if (!safe_read_wstr(uri, &a.uri, true) || !safe_read_wstr(localName, &a.local, true) ||
            !safe_read_wstr(QName, &a.qname, true) || !safe_read_wstr(type, &a.type, true) ||
            !safe_read_wstr(value, &a.value, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (index < 0 || (size_t)index >= attrs_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        attrs_[(size_t)index] = std::move(a);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI setAttributes(VARIANT) override { return E_NOTIMPL; }
    HRESULT WINAPI setLocalName(int32_t index, BSTR s) override
    {
        std::u16string v;
        if (!safe_read_wstr(s, &v, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (index < 0 || (size_t)index >= attrs_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        attrs_[(size_t)index].local = std::move(v);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI setQName(int32_t index, BSTR s) override
    {
        std::u16string v;
        if (!safe_read_wstr(s, &v, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (index < 0 || (size_t)index >= attrs_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        attrs_[(size_t)index].qname = std::move(v);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI setType(int32_t index, BSTR s) override
    {
        std::u16string v;
        if (!safe_read_wstr(s, &v, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (index < 0 || (size_t)index >= attrs_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        attrs_[(size_t)index].type = std::move(v);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI setURI(int32_t index, BSTR s) override
    {
        std::u16string v;
        if (!safe_read_wstr(s, &v, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (index < 0 || (size_t)index >= attrs_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        attrs_[(size_t)index].uri = std::move(v);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI setValue(int32_t index, BSTR s) override
    {
        std::u16string v;
        if (!safe_read_wstr(s, &v, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (index < 0 || (size_t)index >= attrs_.size()) { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        attrs_[(size_t)index].value = std::move(v);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

/* --- SAXXMLReader (ISAXXMLReader + tear-off IMXReaderControl, backed by libxml2 SAX2) --- */

struct ISAXLocator_ : IUnknown {
    virtual HRESULT WINAPI getColumnNumber(int32_t *nColumn) = 0;
    virtual HRESULT WINAPI getLineNumber(int32_t *nLine) = 0;
    virtual HRESULT WINAPI getPublicId(const WCHAR **publicId) = 0;
    virtual HRESULT WINAPI getSystemId(const WCHAR **systemId) = 0;
};

struct ISAXLexicalHandler_ : IUnknown {
    virtual HRESULT WINAPI startDTD(const WCHAR *pName, int32_t nName, const WCHAR *pPublicId, int32_t nPublicId,
                                    const WCHAR *pSystemId, int32_t nSystemId) = 0;
    virtual HRESULT WINAPI endDTD() = 0;
    virtual HRESULT WINAPI startEntity(const WCHAR *pName, int32_t nName) = 0;
    virtual HRESULT WINAPI endEntity(const WCHAR *pName, int32_t nName) = 0;
    virtual HRESULT WINAPI startCDATA() = 0;
    virtual HRESULT WINAPI endCDATA() = 0;
    virtual HRESULT WINAPI comment(const WCHAR *pChars, int32_t nChars) = 0;
};

class LiveSAXLocatorObj final : public ISAXLocator_ {
    class AttrsTearOff final : public ISAXAttributes_ {
        LiveSAXLocatorObj *p_;
    public:
        explicit AttrsTearOff(LiveSAXLocatorObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI getLength(int32_t *n) override { return p_->attrs_->ptr->sax_iface()->getLength(n); }
        HRESULT WINAPI getURI(int32_t i, const WCHAR **u, int32_t *l) override { return p_->attrs_->ptr->sax_iface()->getURI(i, u, l); }
        HRESULT WINAPI getLocalName(int32_t i, const WCHAR **u, int32_t *l) override { return p_->attrs_->ptr->sax_iface()->getLocalName(i, u, l); }
        HRESULT WINAPI getQName(int32_t i, const WCHAR **u, int32_t *l) override { return p_->attrs_->ptr->sax_iface()->getQName(i, u, l); }
        HRESULT WINAPI getName(int32_t i, const WCHAR **u, int32_t *ul, const WCHAR **lo, int32_t *ll, const WCHAR **q, int32_t *ql) override {
            return p_->attrs_->ptr->sax_iface()->getName(i, u, ul, lo, ll, q, ql);
        }
        HRESULT WINAPI getIndexFromName(const WCHAR *u, int32_t ul, const WCHAR *lo, int32_t ll, int32_t *idx) override {
            return p_->attrs_->ptr->sax_iface()->getIndexFromName(u, ul, lo, ll, idx);
        }
        HRESULT WINAPI getIndexFromQName(const WCHAR *q, int32_t ql, int32_t *idx) override {
            return p_->attrs_->ptr->sax_iface()->getIndexFromQName(q, ql, idx);
        }
        HRESULT WINAPI getType(int32_t i, const WCHAR **t, int32_t *tl) override { return p_->attrs_->ptr->sax_iface()->getType(i, t, tl); }
        HRESULT WINAPI getTypeFromName(const WCHAR *u, int32_t ul, const WCHAR *lo, int32_t ll, const WCHAR **t, int32_t *tl) override {
            return p_->attrs_->ptr->sax_iface()->getTypeFromName(u, ul, lo, ll, t, tl);
        }
        HRESULT WINAPI getTypeFromQName(const WCHAR *q, int32_t ql, const WCHAR **t, int32_t *tl) override {
            return p_->attrs_->ptr->sax_iface()->getTypeFromQName(q, ql, t, tl);
        }
        HRESULT WINAPI getValue(int32_t i, const WCHAR **v, int32_t *vl) override { return p_->attrs_->ptr->sax_iface()->getValue(i, v, vl); }
        HRESULT WINAPI getValueFromName(const WCHAR *u, int32_t ul, const WCHAR *lo, int32_t ll, const WCHAR **v, int32_t *vl) override {
            return p_->attrs_->ptr->sax_iface()->getValueFromName(u, ul, lo, ll, v, vl);
        }
        HRESULT WINAPI getValueFromQName(const WCHAR *q, int32_t ql, const WCHAR **v, int32_t *vl) override {
            return p_->attrs_->ptr->sax_iface()->getValueFromQName(q, ql, v, vl);
        }
    };

    LONG refs_ = 1;
    int32_t line_ = 0;
    int32_t col_ = 0;
    std::u16string pub_id_;
    std::u16string sys_id_;
    bool expose_attrs_ = false;
    ComBox<SAXAttributesObj> attrs_;
    AttrsTearOff attrs_to_{ this };
    ~LiveSAXLocatorObj() = default;
public:
    LiveSAXLocatorObj(std::u16string sys_id, bool expose_attrs, ComBox<SAXAttributesObj> attrs)
        : sys_id_(std::move(sys_id)), expose_attrs_(expose_attrs), attrs_(std::move(attrs)) {}

    void set_pos(int32_t line, int32_t col) { line_ = line; col_ = col; }
    void set_public_id(std::u16string pub_id) { pub_id_ = std::move(pub_id); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static const GUID kIID_ISAXLocator = { 0x9B7E472A, 0x0DE4, 0x4640, { 0xBF,0xF3,0x84,0xD3,0x8A,0x05,0x1C,0x31 } };
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == kIID_ISAXLocator) {
            AddRef(); *out = static_cast<ISAXLocator_ *>(this); return S_OK;
        }
        if (expose_attrs_ && attrs_ && *riid == IID_ISAXAttributes_) {
            AddRef(); *out = static_cast<ISAXAttributes_ *>(&attrs_to_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI getColumnNumber(int32_t *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(int32_t))) return E_POINTER;
        *n = col_; return S_OK;
    }
    HRESULT WINAPI getLineNumber(int32_t *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(int32_t))) return E_POINTER;
        *n = line_; return S_OK;
    }
    HRESULT WINAPI getPublicId(const WCHAR **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = pub_id_.empty() ? nullptr : reinterpret_cast<const WCHAR *>(pub_id_.c_str());
        return S_OK;
    }
    HRESULT WINAPI getSystemId(const WCHAR **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = sys_id_.empty() ? nullptr : reinterpret_cast<const WCHAR *>(sys_id_.c_str());
        return S_OK;
    }
};

class SAXXMLReaderObj final : public ISAXXMLReader_ {
    class ControlTearOff final : public IMXReaderControl_ {
        SAXXMLReaderObj *p_;
    public:
        explicit ControlTearOff(SAXXMLReaderObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
        HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
        {
            static const DispNameEntry kNames[] = { { "abort", 1 }, { "resume", 2 }, { "suspend", 3 } };
            return lookup_dispids(kNames, 3, names, n, ids);
        }
        HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
        HRESULT WINAPI abort() override { __atomic_store_n(&p_->aborted_, 1, __ATOMIC_RELEASE); return S_OK; }
        HRESULT WINAPI resume() override { return S_OK; }
        HRESULT WINAPI suspend() override { return S_OK; }
    };

    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ComBox<ISAXContentHandler_> content_;
    ComBox<ISAXErrorHandler_> error_;
    ComBox<IUnknown> dtd_;
    ComBox<IUnknown> resolver_;
    ComBox<IUnknown> vb_content_, vb_error_, vb_dtd_, vb_resolver_;
    ComBox<IUnknown> sax_lexical_, vb_lexical_, sax_decl_, vb_decl_;
    ComBox<IUnknown> sax_filter_parent_, vb_filter_parent_;
    std::u16string base_url_, secure_base_url_;
    std::u16string xmldecl_ver_, xmldecl_enc_, xmldecl_standalone_;
    bool has_xmldecl_ver_ = false, has_xmldecl_enc_ = false, has_xmldecl_standalone_ = false;
    bool feat_namespaces_ = true;
    bool feat_ns_prefixes_ = true;
    bool feat_prohibit_dtd_ = false;
    bool feat_normalize_lb_ = true;
    bool feat_exhaustive_errors_ = false;
    bool is_msxml6_ = false;
    LONG aborted_ = 0;
    ControlTearOff ctrl_{ this };
    ComBox<SAXAttributesObj> reader_attrs_;

    ~SAXXMLReaderObj()
    {
        ComBox<SAXAttributesObj> ra; ra.swap(reader_attrs_);
        ComBox<ISAXContentHandler_> c; c.swap(content_);
        ComBox<ISAXErrorHandler_> e; e.swap(error_);
        ComBox<IUnknown> d; d.swap(dtd_);
        ComBox<IUnknown> r; r.swap(resolver_);
        ComBox<IUnknown> vc; vc.swap(vb_content_);
        ComBox<IUnknown> ve; ve.swap(vb_error_);
        ComBox<IUnknown> vd; vd.swap(vb_dtd_);
        ComBox<IUnknown> vr; vr.swap(vb_resolver_);
        ComBox<IUnknown> sl; sl.swap(sax_lexical_);
        ComBox<IUnknown> vl; vl.swap(vb_lexical_);
        ComBox<IUnknown> sd; sd.swap(sax_decl_);
        ComBox<IUnknown> vdc; vdc.swap(vb_decl_);
        ComBox<IUnknown> sfp; sfp.swap(sax_filter_parent_);
        ComBox<IUnknown> vfp; vfp.swap(vb_filter_parent_);
        pthread_mutex_destroy(&mu_);
    }

    struct SaxParseCtx {
        const std::string *bytes = nullptr;
        size_t scan_off = 0;
        int32_t scan_line = 1;
        int32_t scan_col = 1;
        size_t prev_end_off = 0;
        struct ElemFrame {
            bool self_close = false;
            int32_t line = 0;
            int32_t col = 0;
            std::vector<std::u16string> prefixes;
        };
        std::vector<ElemFrame> stack;
        ISAXContentHandler_ *ch = nullptr;
        ISAXErrorHandler_ *eh = nullptr;
        ISAXLexicalHandler_ *lex = nullptr;
        LiveSAXLocatorObj *loc = nullptr;
        SAXAttributesObj *atts = nullptr;
        bool use_ns = true;
        bool ns_pfx = true;
        bool prohibit_dtd = false;
        bool normalize_lb = true;
        bool raw_utf8_input = true;
        LONG *aborted = nullptr;
        HRESULT hr = S_OK;
        bool err_reported = false;
        bool dtd_rejected = false;
        xmlParserCtxtPtr ctxt = nullptr;

        bool raw_utf8() const
        {
            if (!raw_utf8_input || !ctxt || !ctxt->input) return false;
            if (!ctxt->encoding) return true;
            return xmlStrcasecmp(ctxt->encoding, BAD_CAST "UTF-8") == 0 ||
                   xmlStrcasecmp(ctxt->encoding, BAD_CAST "UTF8") == 0 ||
                   xmlStrcasecmp(ctxt->encoding, BAD_CAST "US-ASCII") == 0 ||
                   xmlStrcasecmp(ctxt->encoding, BAD_CAST "ASCII") == 0;
        }

        void pos_at(size_t off, int32_t *out_line, int32_t *out_col)
        {
            if (!raw_utf8()) {
                *out_line = (ctxt && ctxt->input && ctxt->input->line > 0) ? ctxt->input->line : 1;
                *out_col = (ctxt && ctxt->input && ctxt->input->col > 0) ? ctxt->input->col : 1;
                return;
            }
            if (off > bytes->size()) off = bytes->size();
            if (off < scan_off) {
                scan_off = 0;
                scan_line = 1;
                scan_col = 1;
            }
            const char *d = bytes->data();
            while (scan_off < off) {
                unsigned char c = (unsigned char)d[scan_off];
                if (c == '\r') {
                    scan_line++;
                    scan_col = 1;
                    scan_off++;
                    if (scan_off < off && d[scan_off] == '\n') scan_off++;
                } else if (c == '\n') {
                    scan_line++;
                    scan_col = 1;
                    scan_off++;
                } else {
                    if ((c & 0xC0u) != 0x80u) scan_col++;
                    scan_off++;
                }
            }
            *out_line = scan_line;
            *out_col = scan_col;
        }

        size_t cur_offset() const
        {
            if (!raw_utf8() || !ctxt || !ctxt->input || !ctxt->input->base || !ctxt->input->cur) return prev_end_off;
            ptrdiff_t d = ctxt->input->cur - ctxt->input->base;
            uint64_t total = (uint64_t)ctxt->input->consumed + (d > 0 ? (uint64_t)d : 0u);
            return total > bytes->size() ? bytes->size() : (size_t)total;
        }

        void fail_parse(HRESULT fhr, const WCHAR *msg)
        {
            if (!err_reported) {
                err_reported = true;
                hr = fhr;
                if (eh && probe_com_vtable(eh, 6))
                    eh->fatalError(loc, msg, fhr);
            }
            if (ctxt) xmlStopParser(ctxt);
        }

        bool check_abort()
        {
            if (err_reported) return true;
            if (aborted && __atomic_load_n(aborted, __ATOMIC_ACQUIRE)) {
                static const WCHAR kAbt[] = { 'A','b','o','r','t','e','d',0 };
                fail_parse((HRESULT)0x80004004u, kAbt);
                return true;
            }
            return false;
        }

        void emit_chars_with_lb(size_t raw_start, size_t raw_end, const xmlChar *ch_utf8, int len)
        {
            if (check_abort() || !ch || len <= 0) return;
            int32_t sl = 1, sc = 1;
            pos_at(raw_start, &sl, &sc);
            static const WCHAR kCb[] = { 'C','a','l','l','b','a','c','k',' ','e','r','r','o','r',0 };
            bool can_slice = raw_utf8() && raw_end <= bytes->size() && raw_start < raw_end;
            if (!can_slice) {
                std::u16string txt = utf8_to_u16(std::string(reinterpret_cast<const char *>(ch_utf8), (size_t)len));
                if (!txt.empty()) {
                    loc->set_pos(sl, sc);
                    HRESULT r = ch->characters(reinterpret_cast<const WCHAR *>(txt.c_str()), (int32_t)txt.size());
                    if (r != S_OK) fail_parse(r, kCb);
                }
                return;
            }
            const char *raw = bytes->data() + raw_start;
            size_t raw_len = raw_end - raw_start;
            bool has_crlf = false;
            for (size_t i = 0; i + 1 < raw_len; i++) {
                if (raw[i] == '\r' && raw[i + 1] == '\n') { has_crlf = true; break; }
            }
            if (!normalize_lb) {
                /* Deliver raw un-normalized slice if no entity refs, else utf8 */
                bool has_ent = (memchr(raw, '&', raw_len) != nullptr);
                std::u16string txt = has_ent
                    ? utf8_to_u16(std::string(reinterpret_cast<const char *>(ch_utf8), (size_t)len))
                    : utf8_to_u16(std::string(raw, raw_len));
                if (!txt.empty()) {
                    loc->set_pos(sl, sc);
                    HRESULT r = ch->characters(reinterpret_cast<const WCHAR *>(txt.c_str()), (int32_t)txt.size());
                    if (r != S_OK) fail_parse(r, kCb);
                }
                return;
            }
            if (!has_crlf || memchr(raw, '&', raw_len) != nullptr) {
                std::u16string txt = utf8_to_u16(std::string(reinterpret_cast<const char *>(ch_utf8), (size_t)len));
                if (!txt.empty()) {
                    loc->set_pos(sl, sc);
                    HRESULT r = ch->characters(reinterpret_cast<const WCHAR *>(txt.c_str()), (int32_t)txt.size());
                    if (r != S_OK) fail_parse(r, kCb);
                }
                return;
            }
            /* Split on \r\n to match MSXML SAX chunking and column advancement */
            size_t p = 0;
            int32_t col = sc;
            while (p < raw_len) {
                size_t q = p;
                int32_t adv = 0;
                std::string chunk;
                while (q < raw_len) {
                    unsigned char b = (unsigned char)raw[q];
                    if (b == '\r' && q + 1 < raw_len && raw[q + 1] == '\n') {
                        chunk.push_back('\n');
                        q += 2;
                        adv += 2;
                        break;
                    }
                    if (b == '\r') {
                        chunk.push_back('\n');
                        q++;
                        adv++;
                    } else {
                        chunk.push_back((char)b);
                        if ((b & 0xC0u) != 0x80u) adv++;
                        q++;
                    }
                }
                std::u16string txt = utf8_to_u16(chunk);
                if (!txt.empty()) {
                    loc->set_pos(sl, col);
                    HRESULT r = ch->characters(reinterpret_cast<const WCHAR *>(txt.c_str()), (int32_t)txt.size());
                    if (r != S_OK) { fail_parse(r, kCb); return; }
                }
                col += adv;
                p = q;
            }
        }
    };

    static void sax_cb_internal_subset(void *vctx, const xmlChar *, const xmlChar *ext_id, const xmlChar *)
    {
        auto *ctx = static_cast<SaxParseCtx *>(vctx);
        if (ext_id && ctx->loc) ctx->loc->set_public_id(utf8_to_u16(reinterpret_cast<const char *>(ext_id)));
        if (ctx->prohibit_dtd) {
            ctx->dtd_rejected = true;
            static const WCHAR kDtd[] = { 'D','T','D',' ','i','s',' ','p','r','o','h','i','b','i','t','e','d',0 };
            ctx->loc->set_pos(1, 1);
            ctx->fail_parse((HRESULT)0xC00CE50Bu, kDtd);
        }
    }

    static void sax_cb_start_elem_ns(void *vctx, const xmlChar *localname, const xmlChar *prefix, const xmlChar *uri,
                                     int nb_namespaces, const xmlChar **namespaces,
                                     int nb_attributes, int /*nb_defaulted*/, const xmlChar **attributes)
    {
        auto *ctx = static_cast<SaxParseCtx *>(vctx);
        if (ctx->check_abort() || !ctx->ch) return;
        if (ctx->stack.size() > 512) {
            static const WCHAR kDep[] = { 'M','a','x',' ','d','e','p','t','h',0 };
            ctx->fail_parse(E_FAIL, kDep);
            return;
        }
        static const WCHAR kCb[] = { 'C','a','l','l','b','a','c','k',' ','e','r','r','o','r',0 };
        size_t off = ctx->cur_offset();
        bool self_close = false;
        if (ctx->raw_utf8()) {
            /* For self-closing tags (<a/>), libxml2 fires startElementNs before '>' */
            if (off == 0 || (*ctx->bytes)[off - 1] != '>') {
                size_t gt = ctx->bytes->find('>', off);
                if (gt != std::string::npos) off = gt + 1;
            }
            self_close = (off >= 2 && (*ctx->bytes)[off - 2] == '/');
        }
        int32_t line = 1, col = 1;
        ctx->pos_at(off, &line, &col);
        ctx->loc->set_pos(line, col);

        SaxParseCtx::ElemFrame frame;
        frame.self_close = self_close;
        frame.line = line;
        frame.col = col;
        if (ctx->use_ns) {
            for (int i = 0; i < nb_namespaces; i++) {
                std::u16string pfx = namespaces[i * 2] ? utf8_to_u16(reinterpret_cast<const char *>(namespaces[i * 2])) : std::u16string();
                std::u16string href = namespaces[i * 2 + 1] ? utf8_to_u16(reinterpret_cast<const char *>(namespaces[i * 2 + 1])) : std::u16string();
                frame.prefixes.push_back(pfx);
                HRESULT r = ctx->ch->startPrefixMapping(reinterpret_cast<const WCHAR *>(pfx.c_str()), (int32_t)pfx.size(),
                                                        reinterpret_cast<const WCHAR *>(href.c_str()), (int32_t)href.size());
                if (r != S_OK) { ctx->fail_parse(r, kCb); return; }
                if (ctx->check_abort()) return;
            }
        }
        ctx->stack.push_back(std::move(frame));

        ctx->atts->clear();
        if (ctx->ns_pfx || !ctx->use_ns) {
            for (int i = 0; i < nb_namespaces; i++) {
                std::u16string aq = namespaces[i * 2]
                    ? (u"xmlns:" + utf8_to_u16(reinterpret_cast<const char *>(namespaces[i * 2])))
                    : u"xmlns";
                std::u16string av = namespaces[i * 2 + 1]
                    ? utf8_to_u16(reinterpret_cast<const char *>(namespaces[i * 2 + 1]))
                    : std::u16string();
                ctx->atts->push_attr(std::u16string(), std::u16string(), std::move(aq), u"CDATA", std::move(av));
            }
        }
        for (int i = 0; i < nb_attributes; i++) {
            const xmlChar *al_c = attributes[i * 5 + 0];
            const xmlChar *ap_c = attributes[i * 5 + 1];
            const xmlChar *au_c = attributes[i * 5 + 2];
            const xmlChar *vs_c = attributes[i * 5 + 3];
            const xmlChar *ve_c = attributes[i * 5 + 4];
            std::u16string al = al_c ? utf8_to_u16(reinterpret_cast<const char *>(al_c)) : std::u16string();
            std::u16string au = au_c ? utf8_to_u16(reinterpret_cast<const char *>(au_c)) : std::u16string();
            std::u16string aq = ap_c ? (utf8_to_u16(reinterpret_cast<const char *>(ap_c)) + u":" + al) : al;
            std::string raw_v = (vs_c && ve_c && ve_c >= vs_c)
                ? std::string(reinterpret_cast<const char *>(vs_c), (size_t)(ve_c - vs_c))
                : std::string();
            /* Resolve XML character/predefined entities & attribute whitespace normalization */
            std::string norm;
            norm.reserve(raw_v.size());
            for (size_t k = 0; k < raw_v.size(); k++) {
                if (raw_v[k] == '&') {
                    size_t sc = raw_v.find(';', k + 1);
                    if (sc != std::string::npos && sc - k <= 12) {
                        std::string ent = raw_v.substr(k + 1, sc - k - 1);
                        if (ent == "amp") { norm.push_back('&'); k = sc; continue; }
                        if (ent == "lt") { norm.push_back('<'); k = sc; continue; }
                        if (ent == "gt") { norm.push_back('>'); k = sc; continue; }
                        if (ent == "quot") { norm.push_back('"'); k = sc; continue; }
                        if (ent == "apos") { norm.push_back('\''); k = sc; continue; }
                        if (ent.size() >= 2 && ent[0] == '#') {
                            char *ep = nullptr;
                            unsigned long cp = (ent[1] == 'x' || ent[1] == 'X')
                                ? strtoul(ent.c_str() + 2, &ep, 16)
                                : strtoul(ent.c_str() + 1, &ep, 10);
                            if (ep && *ep == '\0' && cp > 0 && cp <= 0x10FFFFu) {
                                if (cp < 0x80u) norm.push_back((char)cp);
                                else if (cp < 0x800u) { norm.push_back((char)(0xC0u | (cp >> 6))); norm.push_back((char)(0x80u | (cp & 0x3Fu))); }
                                else if (cp < 0x10000u) { norm.push_back((char)(0xE0u | (cp >> 12))); norm.push_back((char)(0x80u | ((cp >> 6) & 0x3Fu))); norm.push_back((char)(0x80u | (cp & 0x3Fu))); }
                                else { norm.push_back((char)(0xF0u | (cp >> 18))); norm.push_back((char)(0x80u | ((cp >> 12) & 0x3Fu))); norm.push_back((char)(0x80u | ((cp >> 6) & 0x3Fu))); norm.push_back((char)(0x80u | (cp & 0x3Fu))); }
                                k = sc; continue;
                            }
                        }
                    }
                }
                if (raw_v[k] == '\r') {
                    norm.push_back(' ');
                    if (k + 1 < raw_v.size() && raw_v[k + 1] == '\n') k++;
                } else if (raw_v[k] == '\n' || raw_v[k] == '\t') {
                    norm.push_back(' ');
                } else {
                    norm.push_back(raw_v[k]);
                }
            }
            if (!ctx->use_ns) { au.clear(); al.clear(); }
            ctx->atts->push_attr(std::move(au), std::move(al), std::move(aq), u"CDATA", utf8_to_u16(norm));
        }

        std::u16string eu = (ctx->use_ns && uri) ? utf8_to_u16(reinterpret_cast<const char *>(uri)) : std::u16string();
        std::u16string el_raw = localname ? utf8_to_u16(reinterpret_cast<const char *>(localname)) : std::u16string();
        std::u16string eq = prefix ? (utf8_to_u16(reinterpret_cast<const char *>(prefix)) + u":" + el_raw) : el_raw;
        std::u16string el = ctx->use_ns ? el_raw : std::u16string();
        HRESULT r = ctx->ch->startElement(reinterpret_cast<const WCHAR *>(eu.c_str()), (int32_t)eu.size(),
                                          reinterpret_cast<const WCHAR *>(el.c_str()), (int32_t)el.size(),
                                          reinterpret_cast<const WCHAR *>(eq.c_str()), (int32_t)eq.size(),
                                          ctx->atts->sax_iface());
        if (r != S_OK) { ctx->fail_parse(r, kCb); return; }
        ctx->prev_end_off = off;
    }

    static void sax_cb_end_elem_ns(void *vctx, const xmlChar *localname, const xmlChar *prefix, const xmlChar *uri)
    {
        auto *ctx = static_cast<SaxParseCtx *>(vctx);
        if (ctx->check_abort() || !ctx->ch) return;
        static const WCHAR kCb[] = { 'C','a','l','l','b','a','c','k',' ','e','r','r','o','r',0 };
        SaxParseCtx::ElemFrame frame;
        if (!ctx->stack.empty()) {
            frame = std::move(ctx->stack.back());
            ctx->stack.pop_back();
        }
        size_t off = ctx->cur_offset();
        if (frame.self_close) {
            ctx->loc->set_pos(frame.line, frame.col);
        } else if (ctx->raw_utf8()) {
            /* MSXML reports endElement position right after "</" */
            size_t lt = (off > 0) ? ctx->bytes->rfind("</", off - 1) : std::string::npos;
            int32_t line = 1, col = 1;
            ctx->pos_at((lt != std::string::npos) ? (lt + 2) : off, &line, &col);
            ctx->loc->set_pos(line, col);
        } else {
            int32_t line = 1, col = 1;
            ctx->pos_at(off, &line, &col);
            ctx->loc->set_pos(line, col);
        }
        std::u16string eu = (ctx->use_ns && uri) ? utf8_to_u16(reinterpret_cast<const char *>(uri)) : std::u16string();
        std::u16string el_raw = localname ? utf8_to_u16(reinterpret_cast<const char *>(localname)) : std::u16string();
        std::u16string eq = prefix ? (utf8_to_u16(reinterpret_cast<const char *>(prefix)) + u":" + el_raw) : el_raw;
        std::u16string el = ctx->use_ns ? el_raw : std::u16string();
        HRESULT r = ctx->ch->endElement(reinterpret_cast<const WCHAR *>(eu.c_str()), (int32_t)eu.size(),
                                        reinterpret_cast<const WCHAR *>(el.c_str()), (int32_t)el.size(),
                                        reinterpret_cast<const WCHAR *>(eq.c_str()), (int32_t)eq.size());
        if (r != S_OK) { ctx->fail_parse(r, kCb); return; }
        if (ctx->check_abort()) return;
        for (size_t i = frame.prefixes.size(); i > 0; i--) {
            const std::u16string &pfx = frame.prefixes[i - 1];
            r = ctx->ch->endPrefixMapping(reinterpret_cast<const WCHAR *>(pfx.c_str()), (int32_t)pfx.size());
            if (r != S_OK) { ctx->fail_parse(r, kCb); return; }
            if (ctx->check_abort()) return;
        }
        ctx->prev_end_off = off;
    }

    static void sax_cb_characters(void *vctx, const xmlChar *ch_utf8, int len)
    {
        auto *ctx = static_cast<SaxParseCtx *>(vctx);
        if (ctx->check_abort() || !ctx->ch || len <= 0) return;
        size_t off = ctx->cur_offset();
        ctx->emit_chars_with_lb(ctx->prev_end_off, off, ch_utf8, len);
        ctx->prev_end_off = off;
    }

    static void sax_cb_cdata(void *vctx, const xmlChar *val, int len)
    {
        auto *ctx = static_cast<SaxParseCtx *>(vctx);
        if (ctx->check_abort()) return;
        static const WCHAR kCb[] = { 'C','a','l','l','b','a','c','k',' ','e','r','r','o','r',0 };
        size_t off = ctx->cur_offset();
        size_t data_start = ctx->prev_end_off, data_end = off;
        if (ctx->raw_utf8()) {
            size_t cd_open = ctx->bytes->find("<![CDATA[", ctx->prev_end_off);
            if (cd_open != std::string::npos && cd_open < off) data_start = cd_open + 9;
            size_t cd_close = (off >= 3) ? ctx->bytes->rfind("]]>", off - 1) : std::string::npos;
            if (cd_close != std::string::npos && cd_close >= data_start) data_end = cd_close;
        }
        int32_t sl = 1, sc = 1;
        ctx->pos_at(data_start, &sl, &sc);
        ctx->loc->set_pos(sl, sc);
        if (ctx->lex && probe_com_vtable(ctx->lex, 10)) {
            HRESULT r = ctx->lex->startCDATA();
            if (r != S_OK) { ctx->fail_parse(r, kCb); return; }
            if (ctx->check_abort()) return;
        }
        if (ctx->ch && len > 0) {
            ctx->emit_chars_with_lb(data_start, data_end, val, len);
            if (ctx->check_abort()) return;
        }
        if (ctx->lex && probe_com_vtable(ctx->lex, 10)) {
            HRESULT r = ctx->lex->endCDATA();
            if (r != S_OK) { ctx->fail_parse(r, kCb); return; }
        }
        ctx->prev_end_off = off;
    }

    static void sax_cb_pi(void *vctx, const xmlChar *target, const xmlChar *data)
    {
        auto *ctx = static_cast<SaxParseCtx *>(vctx);
        if (ctx->check_abort() || !ctx->ch) return;
        static const WCHAR kCb[] = { 'C','a','l','l','b','a','c','k',' ','e','r','r','o','r',0 };
        size_t off = ctx->cur_offset();
        int32_t line = 1, col = 1;
        ctx->pos_at(off, &line, &col);
        ctx->loc->set_pos(line, col);
        std::u16string tgt = target ? utf8_to_u16(reinterpret_cast<const char *>(target)) : std::u16string();
        std::u16string dat = data ? utf8_to_u16(reinterpret_cast<const char *>(data)) : std::u16string();
        if (!ctx->normalize_lb && ctx->raw_utf8()) {
            size_t pi_open = ctx->bytes->find("<?", ctx->prev_end_off);
            if (pi_open != std::string::npos && pi_open < off && off >= 2) {
                size_t ds = pi_open + 2 + (target ? strlen(reinterpret_cast<const char *>(target)) : 0);
                while (ds < off - 2 && ((*ctx->bytes)[ds] == ' ' || (*ctx->bytes)[ds] == '\t' || (*ctx->bytes)[ds] == '\r' || (*ctx->bytes)[ds] == '\n')) ds++;
                if (ds <= off - 2) dat = utf8_to_u16(ctx->bytes->substr(ds, (off - 2) - ds));
            }
        }
        HRESULT r = ctx->ch->processingInstruction(reinterpret_cast<const WCHAR *>(tgt.c_str()), (int32_t)tgt.size(),
                                                   reinterpret_cast<const WCHAR *>(dat.c_str()), (int32_t)dat.size());
        if (r != S_OK) { ctx->fail_parse(r, kCb); return; }
        ctx->prev_end_off = off;
    }

    static void sax_cb_comment(void *vctx, const xmlChar *val)
    {
        auto *ctx = static_cast<SaxParseCtx *>(vctx);
        if (ctx->check_abort()) return;
        static const WCHAR kCb[] = { 'C','a','l','l','b','a','c','k',' ','e','r','r','o','r',0 };
        size_t off = ctx->cur_offset();
        if (ctx->lex && probe_com_vtable(ctx->lex, 10)) {
            int32_t line = 1, col = 1;
            ctx->pos_at(ctx->prev_end_off, &line, &col);
            ctx->loc->set_pos(line, col);
            std::u16string txt = val ? utf8_to_u16(reinterpret_cast<const char *>(val)) : std::u16string();
            HRESULT r = ctx->lex->comment(reinterpret_cast<const WCHAR *>(txt.c_str()), (int32_t)txt.size());
            if (r != S_OK) { ctx->fail_parse(r, kCb); return; }
        }
        ctx->prev_end_off = off;
    }

    HRESULT parse_bytes(const std::string &bytes)
    {
        if (bytes.size() > kMaxXmlBytes) return E_OUTOFMEMORY;
        __atomic_store_n(&aborted_, 0, __ATOMIC_RELEASE);
        ComBox<ISAXContentHandler_> ch;
        ComBox<ISAXErrorHandler_> eh;
        ComBox<IUnknown> dtd, vb_ch, vb_eh, vb_dtd, sax_lex, vb_lex, sax_decl, vb_decl;
        ComBox<SAXAttributesObj> atts_box;
        std::u16string sys_id;
        bool use_ns = true, ns_pfx = true, prohibit_dtd = false, normalize_lb = true, is_v6 = false;
        pthread_mutex_lock(&mu_);
        ch = content_;
        eh = error_;
        dtd = dtd_;
        vb_ch = vb_content_;
        vb_eh = vb_error_;
        vb_dtd = vb_dtd_;
        sax_lex = sax_lexical_;
        vb_lex = vb_lexical_;
        sax_decl = sax_decl_;
        vb_decl = vb_decl_;
        sys_id = base_url_;
        use_ns = feat_namespaces_;
        ns_pfx = feat_ns_prefixes_;
        prohibit_dtd = feat_prohibit_dtd_;
        normalize_lb = feat_normalize_lb_;
        is_v6 = is_msxml6_;
        atts_box = reader_attrs_;
        pthread_mutex_unlock(&mu_);

        if (!atts_box) {
            auto *na = new (std::nothrow) SAXAttributesObj(true);
            if (!na) return E_OUTOFMEMORY;
            ComBox<SAXAttributesObj> nb = adopt_com(na);
            if (!nb) return E_OUTOFMEMORY;
            pthread_mutex_lock(&mu_);
            if (!reader_attrs_) reader_attrs_ = nb;
            atts_box = reader_attrs_;
            pthread_mutex_unlock(&mu_);
        }

        const WCHAR *sys_w = sys_id.empty() ? nullptr : reinterpret_cast<const WCHAR *>(sys_id.c_str());
        HRESULT hr = S_OK;
        bool ran_sax_stream = false;

        if (ch && probe_com_vtable(ch->ptr, 14)) {
            ran_sax_stream = true;
            auto *loc = new (std::nothrow) LiveSAXLocatorObj(sys_id, is_v6, atts_box);
            if (!loc) return E_OUTOFMEMORY;
            loc->set_pos(0, 0);
            static const WCHAR kCbErr[] = { 'C','a','l','l','b','a','c','k',' ','e','r','r','o','r',0 };
            static const WCHAR kXmlErr[] = { 'X','M','L',' ','p','a','r','s','e',' ','e','r','r','o','r',0 };

            HRESULT phr = ch->ptr->putDocumentLocator(loc);
            if (FAILED(phr)) {
                if (eh && probe_com_vtable(eh->ptr, 6)) eh->ptr->fatalError(loc, kCbErr, phr);
                if (vb_eh) tt_p2_web_sax_report_vb_error(vb_eh->ptr, 0, 0, sys_w, kCbErr, phr);
                loc->Release();
                return phr;
            }
            phr = ch->ptr->startDocument();
            if (phr != S_OK) {
                if (eh && probe_com_vtable(eh->ptr, 6)) eh->ptr->fatalError(loc, kCbErr, phr);
                if (vb_eh) tt_p2_web_sax_report_vb_error(vb_eh->ptr, 0, 0, sys_w, kCbErr, phr);
                loc->Release();
                return phr;
            }

            SaxParseCtx ctx;
            ctx.bytes = &bytes;
            ctx.ch = ch->ptr;
            ctx.eh = eh ? eh->ptr : nullptr;
            ctx.lex = sax_lex ? static_cast<ISAXLexicalHandler_ *>(sax_lex->ptr) : nullptr;
            ctx.loc = loc;
            ctx.atts = atts_box->ptr;
            ctx.use_ns = use_ns;
            ctx.ns_pfx = ns_pfx;
            ctx.prohibit_dtd = prohibit_dtd;
            ctx.normalize_lb = normalize_lb;
            if (bytes.size() >= 2 &&
                (((unsigned char)bytes[0] == 0xFF && (unsigned char)bytes[1] == 0xFE) ||
                 ((unsigned char)bytes[0] == 0xFE && (unsigned char)bytes[1] == 0xFF) ||
                 bytes[0] == '\0' || bytes[1] == '\0')) {
                ctx.raw_utf8_input = false;
            }
            ctx.aborted = &aborted_;

            xmlSAXHandler sax{};
            sax.initialized = XML_SAX2_MAGIC;
            sax.internalSubset = sax_cb_internal_subset;
            sax.startElementNs = sax_cb_start_elem_ns;
            sax.endElementNs = sax_cb_end_elem_ns;
            sax.characters = sax_cb_characters;
            sax.cdataBlock = sax_cb_cdata;
            sax.processingInstruction = sax_cb_pi;
            sax.comment = sax_cb_comment;

            xmlParserCtxtPtr ctxt = xmlCreatePushParserCtxt(&sax, &ctx, nullptr, 0, "sax.xml");
            if (!ctxt) { loc->Release(); return E_OUTOFMEMORY; }
            ctx.ctxt = ctxt;
            xmlCtxtUseOptions(ctxt, XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
            int rc = xmlParseChunk(ctxt, bytes.data(), (int)bytes.size(), 1);
            ctx.check_abort();
            bool ok = (rc == 0 && ctxt->wellFormed && !ctx.err_reported);
            if (!ctx.err_reported && !ok) {
                int32_t el = ctxt->input ? ctxt->input->line : 1;
                int32_t ec = ctxt->input ? ctxt->input->col : 1;
                loc->set_pos(el, ec);
                ctx.fail_parse(E_FAIL, kXmlErr);
                if (vb_eh) tt_p2_web_sax_report_vb_error(vb_eh->ptr, el, ec, sys_w, kXmlErr, E_FAIL);
            } else if (ctx.dtd_rejected && vb_eh) {
                static const WCHAR kDtd[] = { 'D','T','D',' ','i','s',' ','p','r','o','h','i','b','i','t','e','d',0 };
                tt_p2_web_sax_report_vb_error(vb_eh->ptr, 1, 1, sys_w, kDtd, (HRESULT)0xC00CE50Bu);
            }
            xmlFreeParserCtxt(ctxt);
            hr = ctx.hr;
            if (hr == S_OK && !ctx.err_reported) {
                loc->set_pos(0, 0);
                hr = ch->ptr->endDocument();
                if (hr != S_OK && eh && probe_com_vtable(eh->ptr, 6))
                    eh->ptr->fatalError(loc, kCbErr, hr);
            }
            loc->Release();
            if (hr != S_OK) return hr;
        }

        if (!ran_sax_stream || vb_ch || vb_lex || sax_decl || vb_decl || dtd || vb_dtd) {
            static const GUID kIID_ISAXLocator = { 0x9B7E472A, 0x0DE4, 0x4640, { 0xBF,0xF3,0x84,0xD3,0x8A,0x05,0x1C,0x31 } };
            xmlDocPtr doc = xmlReadMemory(bytes.data(), (int)bytes.size(), "sax.xml", nullptr,
                                          XML_PARSE_NONET | XML_PARSE_COMPACT | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
            if (!doc) {
                static const WCHAR kMsg[] = { 'X','M','L',' ','p','a','r','s','e',' ','e','r','r','o','r',0 };
                if (eh && probe_com_vtable(eh->ptr, 6)) {
                    IUnknown *loc = nullptr;
                    tt_p2_web_create_sax_locator(1, 1, nullptr, sys_w, kIID_ISAXLocator, reinterpret_cast<void **>(&loc));
                    eh->ptr->fatalError(loc, kMsg, E_FAIL);
                    if (loc) loc->Release();
                }
                if (vb_eh) tt_p2_web_sax_report_vb_error(vb_eh->ptr, 1, 1, sys_w, kMsg, E_FAIL);
                return E_FAIL;
            }
            if (prohibit_dtd && (doc->intSubset || doc->extSubset)) {
                xmlFreeDoc(doc);
                static const WCHAR kDtd[] = { 'D','T','D',' ','i','s',' ','p','r','o','h','i','b','i','t','e','d',0 };
                if (eh && probe_com_vtable(eh->ptr, 6)) {
                    IUnknown *loc = nullptr;
                    tt_p2_web_create_sax_locator(1, 1, nullptr, sys_w, kIID_ISAXLocator, reinterpret_cast<void **>(&loc));
                    eh->ptr->fatalError(loc, kDtd, (HRESULT)0xC00CE50Bu);
                    if (loc) loc->Release();
                }
                if (vb_eh) tt_p2_web_sax_report_vb_error(vb_eh->ptr, 1, 1, sys_w, kDtd, (HRESULT)0xC00CE50Bu);
                return (HRESULT)0xC00CE50Bu;
            }
            if (vb_ch || (!ran_sax_stream && sax_lex) || vb_lex || sax_decl || vb_decl || dtd || vb_dtd) {
                hr = tt_p2_web_sax_dispatch_vb(
                    vb_ch ? vb_ch->ptr : nullptr,
                    (!ran_sax_stream && sax_lex) ? sax_lex->ptr : nullptr,
                    vb_lex ? vb_lex->ptr : nullptr,
                    sax_decl ? sax_decl->ptr : nullptr,
                    vb_decl ? vb_decl->ptr : nullptr,
                    dtd ? dtd->ptr : nullptr,
                    vb_dtd ? vb_dtd->ptr : nullptr,
                    doc, sys_w, use_ns, ns_pfx, &aborted_);
            }
            xmlFreeDoc(doc);
        }
        return hr;
    }

public:
    explicit SAXXMLReaderObj(bool default_prohibit_dtd = false)
        : feat_prohibit_dtd_(default_prohibit_dtd), is_msxml6_(default_prohibit_dtd) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_ISAXXMLReader_) {
            AddRef(); *out = static_cast<ISAXXMLReader_ *>(this); return S_OK;
        }
        if (*riid == IID_IMXReaderControl_) {
            AddRef(); *out = static_cast<IMXReaderControl_ *>(&ctrl_); return S_OK;
        }
        return tt_p2_web_sax_reader_qi(this, *riid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI getFeature(const WCHAR *pFeature, VARIANT_BOOL *pValue) override
    {
        if (!pValue || !tt_mem_writable(pValue, sizeof(VARIANT_BOOL))) return E_POINTER;
        std::u16string f;
        if (!safe_read_wstr(pFeature, &f, false)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (ascii_ieq_cstr(f, "http://xml.org/sax/features/namespaces")) *pValue = feat_namespaces_ ? VARIANT_TRUE : VARIANT_FALSE;
        else if (ascii_ieq_cstr(f, "http://xml.org/sax/features/namespace-prefixes")) *pValue = feat_ns_prefixes_ ? VARIANT_TRUE : VARIANT_FALSE;
        else if (ascii_ieq_cstr(f, "prohibit-dtd")) *pValue = feat_prohibit_dtd_ ? VARIANT_TRUE : VARIANT_FALSE;
        else if (ascii_ieq_cstr(f, "normalize-line-breaks")) *pValue = feat_normalize_lb_ ? VARIANT_TRUE : VARIANT_FALSE;
        else if (ascii_ieq_cstr(f, "exhaustive-errors")) *pValue = feat_exhaustive_errors_ ? VARIANT_TRUE : VARIANT_FALSE;
        else { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI putFeature(const WCHAR *pFeature, VARIANT_BOOL vfValue) override
    {
        std::u16string f;
        if (!safe_read_wstr(pFeature, &f, false)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        if (ascii_ieq_cstr(f, "http://xml.org/sax/features/namespaces")) feat_namespaces_ = (vfValue == VARIANT_TRUE);
        else if (ascii_ieq_cstr(f, "http://xml.org/sax/features/namespace-prefixes")) feat_ns_prefixes_ = (vfValue == VARIANT_TRUE);
        else if (ascii_ieq_cstr(f, "prohibit-dtd")) feat_prohibit_dtd_ = (vfValue == VARIANT_TRUE);
        else if (ascii_ieq_cstr(f, "normalize-line-breaks")) feat_normalize_lb_ = (vfValue == VARIANT_TRUE);
        else if (ascii_ieq_cstr(f, "exhaustive-errors")) feat_exhaustive_errors_ = (vfValue == VARIANT_TRUE);
        else { pthread_mutex_unlock(&mu_); return E_INVALIDARG; }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI getProperty(const WCHAR *pProp, VARIANT *pValue) override
    {
        if (!pValue || !tt_mem_writable(pValue, sizeof(VARIANT))) return E_POINTER;
        std::u16string p;
        if (!safe_read_wstr(pProp, &p, false)) return E_INVALIDARG;
        tt_VariantInit(pValue);
        ComBox<IUnknown> got;
        bool known = true;
        bool is_bstr_prop = false;
        bool has_bstr = false;
        std::u16string bstr_val;
        pthread_mutex_lock(&mu_);
        if (ascii_ieq_cstr(p, "http://xml.org/sax/properties/lexical-handler"))
            got = sax_lexical_ ? sax_lexical_ : vb_lexical_;
        else if (ascii_ieq_cstr(p, "http://xml.org/sax/properties/declaration-handler"))
            got = sax_decl_ ? sax_decl_ : vb_decl_;
        else if (ascii_ieq_cstr(p, "xmldecl-version")) {
            is_bstr_prop = true; has_bstr = has_xmldecl_ver_; bstr_val = xmldecl_ver_;
        } else if (ascii_ieq_cstr(p, "xmldecl-encoding")) {
            is_bstr_prop = true; has_bstr = has_xmldecl_enc_; bstr_val = xmldecl_enc_;
        } else if (ascii_ieq_cstr(p, "xmldecl-standalone")) {
            is_bstr_prop = true; has_bstr = has_xmldecl_standalone_; bstr_val = xmldecl_standalone_;
        } else if (p == u"__vb_content_handler") got = vb_content_;
        else if (p == u"__vb_error_handler") got = vb_error_;
        else if (p == u"__vb_dtd_handler") got = vb_dtd_;
        else if (p == u"__vb_entity_resolver") got = vb_resolver_;
        else if (p == u"__sax_filter_parent") got = sax_filter_parent_;
        else if (p == u"__vb_filter_parent") got = vb_filter_parent_;
        else
            known = false;
        pthread_mutex_unlock(&mu_);
        if (!known) return E_INVALIDARG;
        if (is_bstr_prop) {
            pValue->vt = VT_BSTR;
            pValue->bstrVal = has_bstr ? alloc_bstr(bstr_val) : nullptr;
            if (has_bstr && !pValue->bstrVal) return E_OUTOFMEMORY;
            return S_OK;
        }
        if (got) {
            got->ptr->AddRef();
            pValue->vt = VT_UNKNOWN;
            pValue->punkVal = got->ptr;
        }
        return S_OK;
    }
    HRESULT WINAPI putProperty(const WCHAR *pProp, VARIANT val) override
    {
        std::u16string p;
        if (!safe_read_wstr(pProp, &p, false)) return E_INVALIDARG;
        VARIANT v;
        if (unwrap_byref_readonly(&val, &v) < 0) return E_INVALIDARG;
        IUnknown *raw = ((v.vt == VT_UNKNOWN || v.vt == VT_DISPATCH) && v.punkVal) ? v.punkVal : nullptr;
        if (raw && !probe_com_ptr(raw)) return E_INVALIDARG;

        static const GUID kIID_ISAXLex  = { 0x7F85D5F5, 0x47A8, 0x4497, { 0xBD,0xA5,0x84,0xBA,0x04,0x81,0x9E,0xA6 } };
        static const GUID kIID_IVBLex   = { 0x032AAC35, 0x8C0E, 0x4D9D, { 0x97,0x9F,0xE3,0xB7,0x02,0x93,0x55,0x76 } };
        static const GUID kIID_ISAXDecl = { 0x862629AC, 0x771A, 0x47B2, { 0x83,0x37,0x4E,0x68,0x43,0xC1,0xBE,0x90 } };
        static const GUID kIID_IVBDecl  = { 0xE8917260, 0x7579, 0x4BE1, { 0xB5,0xDD,0x7A,0xFB,0xFA,0x6F,0x07,0x7B } };

        if (ascii_ieq_cstr(p, "http://xml.org/sax/properties/lexical-handler")) {
            ComBox<IUnknown> ns, nv, os, ov;
            if (raw) {
                IUnknown *q = nullptr;
                if (raw->QueryInterface(kIID_ISAXLex, (void **)&q) >= 0 && q) {
                    if (probe_com_vtable(q, 10)) ns = adopt_com(q);
                    else if (probe_com_ptr(q)) q->Release();
                } else if (raw->QueryInterface(kIID_IVBLex, (void **)&q) >= 0 && q) {
                    if (probe_com_vtable(q, 14)) nv = adopt_com(q);
                    else if (probe_com_ptr(q)) q->Release();
                }
            }
            pthread_mutex_lock(&mu_);
            os.swap(sax_lexical_); sax_lexical_ = std::move(ns);
            ov.swap(vb_lexical_); vb_lexical_ = std::move(nv);
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        if (ascii_ieq_cstr(p, "http://xml.org/sax/properties/declaration-handler")) {
            ComBox<IUnknown> ns, nv, os, ov;
            if (raw) {
                IUnknown *q = nullptr;
                if (raw->QueryInterface(kIID_ISAXDecl, (void **)&q) >= 0 && q) {
                    if (probe_com_vtable(q, 7)) ns = adopt_com(q);
                    else if (probe_com_ptr(q)) q->Release();
                } else if (raw->QueryInterface(kIID_IVBDecl, (void **)&q) >= 0 && q) {
                    if (probe_com_vtable(q, 11)) nv = adopt_com(q);
                    else if (probe_com_ptr(q)) q->Release();
                }
            }
            pthread_mutex_lock(&mu_);
            os.swap(sax_decl_); sax_decl_ = std::move(ns);
            ov.swap(vb_decl_); vb_decl_ = std::move(nv);
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        if (p == u"__vb_content_handler" || p == u"__vb_error_handler" ||
            p == u"__vb_dtd_handler" || p == u"__vb_entity_resolver" ||
            p == u"__sax_filter_parent" || p == u"__vb_filter_parent") {
            ComBox<IUnknown> nb, old;
            if (raw) { raw->AddRef(); nb = adopt_com(raw); }
            pthread_mutex_lock(&mu_);
            if (p == u"__vb_content_handler") { old.swap(vb_content_); vb_content_ = std::move(nb); }
            else if (p == u"__vb_error_handler") { old.swap(vb_error_); vb_error_ = std::move(nb); }
            else if (p == u"__vb_dtd_handler") { old.swap(vb_dtd_); vb_dtd_ = std::move(nb); }
            else if (p == u"__vb_entity_resolver") { old.swap(vb_resolver_); vb_resolver_ = std::move(nb); }
            else if (p == u"__sax_filter_parent") { old.swap(sax_filter_parent_); sax_filter_parent_ = std::move(nb); }
            else { old.swap(vb_filter_parent_); vb_filter_parent_ = std::move(nb); }
            pthread_mutex_unlock(&mu_);
            return S_OK;
        }
        return S_OK;
    }
    HRESULT WINAPI getEntityResolver(IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        ComBox<IUnknown> r;
        pthread_mutex_lock(&mu_); r = resolver_; pthread_mutex_unlock(&mu_);
        if (r) r->ptr->AddRef();
        *pp = r ? r->ptr : nullptr;
        return S_OK;
    }
    HRESULT WINAPI putEntityResolver(IUnknown *r) override
    {
        ComBox<IUnknown> nb, old;
        if (r) { if (!probe_com_vtable(r, 4)) return E_INVALIDARG; r->AddRef(); nb = adopt_com(r); }
        pthread_mutex_lock(&mu_); old.swap(resolver_); resolver_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI getContentHandler(ISAXContentHandler_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        ComBox<ISAXContentHandler_> c;
        pthread_mutex_lock(&mu_); c = content_; pthread_mutex_unlock(&mu_);
        if (c) c->ptr->AddRef();
        *pp = c ? c->ptr : nullptr;
        return S_OK;
    }
    HRESULT WINAPI putContentHandler(ISAXContentHandler_ *c) override
    {
        ComBox<ISAXContentHandler_> nb, old;
        if (c) { if (!probe_com_vtable(c, 14)) return E_INVALIDARG; c->AddRef(); nb = adopt_com(c); }
        pthread_mutex_lock(&mu_); old.swap(content_); content_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI getDTDHandler(IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        ComBox<IUnknown> d;
        pthread_mutex_lock(&mu_); d = dtd_; pthread_mutex_unlock(&mu_);
        if (d) d->ptr->AddRef();
        *pp = d ? d->ptr : nullptr;
        return S_OK;
    }
    HRESULT WINAPI putDTDHandler(IUnknown *d) override
    {
        ComBox<IUnknown> nb, old;
        if (d) { if (!probe_com_vtable(d, 5)) return E_INVALIDARG; d->AddRef(); nb = adopt_com(d); }
        pthread_mutex_lock(&mu_); old.swap(dtd_); dtd_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI getErrorHandler(ISAXErrorHandler_ **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        ComBox<ISAXErrorHandler_> e;
        pthread_mutex_lock(&mu_); e = error_; pthread_mutex_unlock(&mu_);
        if (e) e->ptr->AddRef();
        *pp = e ? e->ptr : nullptr;
        return S_OK;
    }
    HRESULT WINAPI putErrorHandler(ISAXErrorHandler_ *e) override
    {
        ComBox<ISAXErrorHandler_> nb, old;
        if (e) { if (!probe_com_vtable(e, 6)) return E_INVALIDARG; e->AddRef(); nb = adopt_com(e); }
        pthread_mutex_lock(&mu_); old.swap(error_); error_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI getBaseURL(const WCHAR **pBaseUrl) override
    {
        if (!pBaseUrl || !tt_mem_writable(pBaseUrl, sizeof(void *))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        *pBaseUrl = base_url_.empty() ? nullptr : reinterpret_cast<const WCHAR *>(base_url_.c_str());
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI putBaseURL(const WCHAR *pBaseUrl) override
    {
        std::u16string s;
        if (!safe_read_wstr(pBaseUrl, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); base_url_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI getSecureBaseURL(const WCHAR **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        pthread_mutex_lock(&mu_);
        *p = secure_base_url_.empty() ? nullptr : reinterpret_cast<const WCHAR *>(secure_base_url_.c_str());
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI putSecureBaseURL(const WCHAR *s) override
    {
        std::u16string u;
        if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); secure_base_url_ = std::move(u); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    static void extract_xmldecl(const std::string &bytes, std::u16string *ver, bool *has_ver,
                                std::u16string *enc, bool *has_enc, std::u16string *st, bool *has_st,
                                size_t *enc_attr_start = nullptr, size_t *enc_attr_end = nullptr)
    {
        *has_ver = *has_enc = *has_st = false;
        ver->clear(); enc->clear(); st->clear();
        size_t s = 0;
        if (bytes.size() >= 3 && (unsigned char)bytes[0] == 0xEF && (unsigned char)bytes[1] == 0xBB && (unsigned char)bytes[2] == 0xBF)
            s = 3;
        if (bytes.compare(s, 5, "<?xml") != 0 || s + 5 >= bytes.size() ||
            (bytes[s + 5] != ' ' && bytes[s + 5] != '\t' && bytes[s + 5] != '\r' && bytes[s + 5] != '\n'))
            return;
        size_t end = bytes.find("?>", s + 5);
        if (end == std::string::npos) return;
        auto find_attr = [&](const char *name, std::u16string *out, bool *has, size_t *a0, size_t *a1) {
            size_t nlen = strlen(name);
            size_t p = bytes.find(name, s + 5);
            while (p != std::string::npos && p < end) {
                bool left_ok = (bytes[p - 1] == ' ' || bytes[p - 1] == '\t' || bytes[p - 1] == '\r' || bytes[p - 1] == '\n');
                size_t q = p + nlen;
                while (q < end && (bytes[q] == ' ' || bytes[q] == '\t' || bytes[q] == '\r' || bytes[q] == '\n')) q++;
                if (left_ok && q < end && bytes[q] == '=') {
                    q++;
                    while (q < end && (bytes[q] == ' ' || bytes[q] == '\t' || bytes[q] == '\r' || bytes[q] == '\n')) q++;
                    if (q < end && (bytes[q] == '"' || bytes[q] == '\'')) {
                        char quote = bytes[q++];
                        size_t val_end = bytes.find(quote, q);
                        if (val_end != std::string::npos && val_end < end) {
                            *out = utf8_to_u16(bytes.substr(q, val_end - q));
                            *has = true;
                            if (a0) *a0 = p;
                            if (a1) *a1 = val_end + 1;
                            return;
                        }
                    }
                }
                p = bytes.find(name, p + 1);
            }
        };
        find_attr("version", ver, has_ver, nullptr, nullptr);
        find_attr("encoding", enc, has_enc, enc_attr_start, enc_attr_end);
        find_attr("standalone", st, has_st, nullptr, nullptr);
    }
    HRESULT WINAPI parse(VARIANT varInput) override
    {
        VARIANT v;
        if (unwrap_byref_readonly(&varInput, &v) < 0) return E_INVALIDARG;
        std::string bytes;
        bool from_bstr = false;
        if (v.vt == VT_BSTR) {
            std::u16string w;
            if (!safe_read_wstr(v.bstrVal, &w, true)) return E_INVALIDARG;
            bytes = u16_to_utf8(w);
            from_bstr = true;
        } else if ((v.vt == VT_UNKNOWN || v.vt == VT_DISPATCH) && v.punkVal) {
            if (!probe_com_ptr(v.punkVal)) return E_INVALIDARG;
            HRESULT hr = tt_msxml_read_stream(v.punkVal, &bytes);
            if (hr < 0) return hr;
        } else if (v.vt == (VT_ARRAY | VT_UI1) && v.parray && tt_mem_readable(v.parray, sizeof(SAFEARRAY))) {
            SAFEARRAY *sa = v.parray;
            if (sa->cDims != 1 || sa->cbElements != 1) return E_INVALIDARG;
            ULONG n = sa->rgsabound[0].cElements;
            if (n > kMaxXmlBytes) return E_OUTOFMEMORY;
            if (n > 0) {
                if (!sa->pvData || !tt_mem_readable(sa->pvData, n)) return E_INVALIDARG;
                bytes.assign(static_cast<const char *>(sa->pvData), n);
            }
        } else {
            return E_INVALIDARG;
        }
        std::u16string dv, de, ds;
        bool hv = false, he = false, hs = false;
        size_t ea0 = 0, ea1 = 0;
        extract_xmldecl(bytes, &dv, &hv, &de, &he, &ds, &hs, &ea0, &ea1);
        pthread_mutex_lock(&mu_);
        xmldecl_ver_ = std::move(dv); has_xmldecl_ver_ = hv;
        xmldecl_enc_ = std::move(de); has_xmldecl_enc_ = he;
        xmldecl_standalone_ = std::move(ds); has_xmldecl_standalone_ = hs;
        pthread_mutex_unlock(&mu_);
        if (from_bstr && he && ea1 > ea0) bytes.replace(ea0, ea1 - ea0, ea1 - ea0, ' ');
        return parse_bytes(bytes);
    }
    HRESULT WINAPI parseURL(const WCHAR *url) override
    {
        std::u16string u;
        if (!safe_read_wstr(url, &u, false) || u.empty()) return E_INVALIDARG;
        auto cf = lookup_fn<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("kernel32", "CreateFileW");
        auto rf = lookup_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *)>("kernel32", "ReadFile");
        auto ch = lookup_fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
        if (!cf || !rf || !ch) return E_FAIL;
        HANDLE h = cf(reinterpret_cast<const WCHAR *>(u.c_str()), 0x80000000u, 1, nullptr, 3, 0x80, nullptr);
        if (h == (HANDLE)(LONG_PTR)-1 || !h) return E_FAIL;
        std::string bytes;
        char buf[4096];
        DWORD got = 0;
        while (rf(h, buf, sizeof buf, &got, nullptr) && got > 0) {
            if (got > kMaxXmlBytes - bytes.size()) { ch(h); return E_OUTOFMEMORY; }
            bytes.append(buf, got);
        }
        ch(h);
        return parse_bytes(bytes);
    }
};

/* --- MXXMLWriter / MXHTMLWriter (IMXWriter + tear-off ISAXContentHandler) --- */

class MXWriterObj final : public IMXWriter_ {
    class ContentTearOff final : public ISAXContentHandler_ {
        MXWriterObj *p_;
    public:
        explicit ContentTearOff(MXWriterObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI putDocumentLocator(IUnknown *) override { return S_OK; }
        HRESULT WINAPI startDocument() override { return p_->on_start_doc(); }
        HRESULT WINAPI endDocument() override { return p_->on_end_doc(); }
        HRESULT WINAPI startPrefixMapping(const WCHAR *, int32_t, const WCHAR *, int32_t) override { return S_OK; }
        HRESULT WINAPI endPrefixMapping(const WCHAR *, int32_t) override { return S_OK; }
        HRESULT WINAPI startElement(const WCHAR *uri, int32_t nUri, const WCHAR *ln, int32_t nLn,
                                    const WCHAR *qn, int32_t nQn, ISAXAttributes_ *pAttr) override
        {
            return p_->on_start_elem(uri, nUri, ln, nLn, qn, nQn, pAttr);
        }
        HRESULT WINAPI endElement(const WCHAR *uri, int32_t nUri, const WCHAR *ln, int32_t nLn,
                                  const WCHAR *qn, int32_t nQn) override
        {
            return p_->on_end_elem(uri, nUri, ln, nLn, qn, nQn);
        }
        HRESULT WINAPI characters(const WCHAR *c, int32_t n) override { return p_->on_chars(c, n); }
        HRESULT WINAPI ignorableWhitespace(const WCHAR *c, int32_t n) override { return p_->on_chars(c, n); }
        HRESULT WINAPI processingInstruction(const WCHAR *t, int32_t nt, const WCHAR *d, int32_t nd) override
        {
            return p_->on_pi(t, nt, d, nd);
        }
        HRESULT WINAPI skippedEntity(const WCHAR *, int32_t) override { return S_OK; }
    };

    LONG refs_ = 1;
    bool html_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string encoding_ = u"UTF-16";
    std::u16string version_ = u"1.0";
    bool bom_ = true;
    bool indent_ = false;
    bool standalone_ = false;
    bool omit_decl_ = false;
    bool disable_esc_ = false;
    bool open_tag_ = false;
    std::u16string buf_;
    ComBox<ISequentialStream_> out_stream_;
    ContentTearOff ch_{ this };
    SaxDispExTearOff<MXWriterObj> dispex_{ this };

    ~MXWriterObj()
    {
        ComBox<ISequentialStream_> s; s.swap(out_stream_);
        pthread_mutex_destroy(&mu_);
    }

    static void append_escaped(std::u16string &dst, const std::u16string &src, bool for_attr)
    {
        for (char16_t c : src) {
            if (c == '&') dst.append(u"&amp;");
            else if (c == '<') dst.append(u"&lt;");
            else if (c == '>') dst.append(u"&gt;");
            else if (for_attr && c == '"') dst.append(u"&quot;");
            else dst.push_back(c);
        }
    }

    void close_open_tag_locked()
    {
        if (open_tag_) {
            buf_.push_back('>');
            open_tag_ = false;
        }
    }

    HRESULT on_start_doc()
    {
        pthread_mutex_lock(&mu_);
        close_open_tag_locked();
        if (!html_ && !omit_decl_) {
            buf_.append(u"<?xml version=\"");
            buf_.append(version_);
            buf_.append(u"\" encoding=\"");
            buf_.append(encoding_);
            buf_.append(u"\" standalone=\"");
            buf_.append(standalone_ ? u"yes" : u"no");
            buf_.append(u"\"?>\r\n");
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

    HRESULT on_end_doc()
    {
        pthread_mutex_lock(&mu_);
        close_open_tag_locked();
        pthread_mutex_unlock(&mu_);
        return flush();
    }

    HRESULT on_start_elem(const WCHAR *uri, int32_t nUri, const WCHAR *ln, int32_t nLn,
                          const WCHAR *qn, int32_t nQn, ISAXAttributes_ *pAttr)
    {
        if (!uri || !ln || !qn) return E_INVALIDARG;
        std::u16string u, l, q;
        if (!safe_read_wstr_len(uri, nUri, &u) || !safe_read_wstr_len(ln, nLn, &l) || !safe_read_wstr_len(qn, nQn, &q))
            return E_INVALIDARG;
        const std::u16string &name = !q.empty() ? q : l;

        /* Read attributes from guest ISAXAttributes OUTSIDE mu_! */
        std::vector<std::pair<std::u16string, std::u16string>> attrs;
        if (probe_com_ptr(pAttr)) {
            int32_t count = 0;
            if (pAttr->getLength(&count) >= 0 && count > 0 && count < 4096) {
                for (int32_t i = 0; i < count; i++) {
                    const WCHAR *aq = nullptr, *av = nullptr;
                    int32_t aql = 0, avl = 0;
                    if (pAttr->getQName(i, &aq, &aql) >= 0 && pAttr->getValue(i, &av, &avl) >= 0) {
                        std::u16string aq_s, av_s;
                        if (safe_read_wstr_len(aq, aql, &aq_s) && safe_read_wstr_len(av, avl, &av_s))
                            attrs.push_back({ std::move(aq_s), std::move(av_s) });
                    }
                }
            }
        }

        pthread_mutex_lock(&mu_);
        close_open_tag_locked();
        buf_.push_back('<');
        buf_.append(name);
        for (const auto &kv : attrs) {
            buf_.push_back(' ');
            buf_.append(kv.first);
            buf_.append(u"=\"");
            if (disable_esc_) buf_.append(kv.second);
            else append_escaped(buf_, kv.second, true);
            buf_.push_back('"');
        }
        open_tag_ = true;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

    HRESULT on_end_elem(const WCHAR *uri, int32_t nUri, const WCHAR *ln, int32_t nLn,
                        const WCHAR *qn, int32_t nQn)
    {
        if (!uri || !ln || !qn) return E_INVALIDARG;
        std::u16string u, l, q;
        if (!safe_read_wstr_len(uri, nUri, &u) || !safe_read_wstr_len(ln, nLn, &l) || !safe_read_wstr_len(qn, nQn, &q))
            return E_INVALIDARG;
        const std::u16string &name = !q.empty() ? q : l;
        pthread_mutex_lock(&mu_);
        if (open_tag_) {
            buf_.append(u"/>");
            open_tag_ = false;
        } else {
            buf_.append(u"</");
            buf_.append(name);
            buf_.push_back('>');
        }
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

    HRESULT on_chars(const WCHAR *c, int32_t n)
    {
        std::u16string s;
        if (!safe_read_wstr_len(c, n, &s)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        close_open_tag_locked();
        if (disable_esc_) buf_.append(s);
        else append_escaped(buf_, s, false);
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

    HRESULT on_pi(const WCHAR *t, int32_t nt, const WCHAR *d, int32_t nd)
    {
        std::u16string tgt, dat;
        if (!safe_read_wstr_len(t, nt, &tgt) || !safe_read_wstr_len(d, nd, &dat)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        close_open_tag_locked();
        buf_.append(u"<?");
        buf_.append(tgt);
        if (!dat.empty()) { buf_.push_back(' '); buf_.append(dat); }
        buf_.append(u"?>");
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }

public:
    explicit MXWriterObj(bool is_html) : html_(is_html) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IMXWriter_) {
            AddRef(); *out = static_cast<IMXWriter_ *>(this); return S_OK;
        }
        if (*riid == IID_IDispatchEx_) {
            AddRef(); *out = static_cast<IDispatchEx_ *>(&dispex_); return S_OK;
        }
        if (*riid == IID_ISAXContentHandler_) {
            AddRef(); *out = static_cast<ISAXContentHandler_ *>(&ch_); return S_OK;
        }
        return tt_p2_web_mx_writer_qi(this, *riid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        return lookup_dispids(nullptr, 0, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

    HRESULT WINAPI put_output(VARIANT Destination) override
    {
        VARIANT v;
        if (deref_variant(&Destination, &v) < 0) return E_INVALIDARG;
        ComBox<ISequentialStream_> new_stm, old;
        if ((v.vt == VT_UNKNOWN || v.vt == VT_DISPATCH) && v.punkVal) {
            if (!probe_com_ptr(v.punkVal)) return E_INVALIDARG;
            void *pv = nullptr;
            if (v.punkVal->QueryInterface(IID_ISequentialStream_, &pv) >= 0 && pv)
                new_stm = adopt_com(static_cast<ISequentialStream_ *>(pv));
            else if (v.punkVal->QueryInterface(IID_IStream_, &pv) >= 0 && pv)
                new_stm = adopt_com(static_cast<ISequentialStream_ *>(pv));
            else
                return E_INVALIDARG;
        } else if (v.vt != VT_EMPTY && v.vt != VT_BSTR) {
            return E_INVALIDARG;
        }
        pthread_mutex_lock(&mu_);
        old.swap(out_stream_);
        out_stream_ = std::move(new_stm);
        buf_.clear();
        open_tag_ = false;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_output(VARIANT *Destination) override
    {
        if (!Destination || !tt_mem_writable(Destination, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(Destination);
        ComBox<ISequentialStream_> stm;
        std::u16string b;
        pthread_mutex_lock(&mu_);
        stm = out_stream_;
        b = buf_;
        if (open_tag_) b.push_back('>');
        pthread_mutex_unlock(&mu_);
        if (stm) {
            stm->ptr->AddRef();
            Destination->vt = VT_UNKNOWN;
            Destination->punkVal = stm->ptr;
            return S_OK;
        }
        Destination->vt = VT_BSTR;
        Destination->bstrVal = alloc_bstr(b);
        return Destination->bstrVal ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_encoding(BSTR enc) override
    {
        std::u16string s;
        if (!safe_read_wstr(enc, &s, false) || s.empty()) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); encoding_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_encoding(BSTR *enc) override
    {
        if (!enc || !tt_mem_writable(enc, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = encoding_; pthread_mutex_unlock(&mu_);
        *enc = alloc_bstr(s);
        return *enc ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_byteOrderMark(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); bom_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_byteOrderMark(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; pthread_mutex_lock(&mu_); *v = bom_ ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_indent(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); indent_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_indent(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; pthread_mutex_lock(&mu_); *v = indent_ ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_standalone(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); standalone_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_standalone(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; pthread_mutex_lock(&mu_); *v = standalone_ ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_omitXMLDeclaration(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); omit_decl_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_omitXMLDeclaration(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; pthread_mutex_lock(&mu_); *v = omit_decl_ ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_version(BSTR ver) override
    {
        std::u16string s;
        if (!safe_read_wstr(ver, &s, false) || s.empty()) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); version_ = std::move(s); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI get_version(BSTR *ver) override
    {
        if (!ver || !tt_mem_writable(ver, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = version_; pthread_mutex_unlock(&mu_);
        *ver = alloc_bstr(s);
        return *ver ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_disableOutputEscaping(VARIANT_BOOL v) override { pthread_mutex_lock(&mu_); disable_esc_ = (v != VARIANT_FALSE); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_disableOutputEscaping(VARIANT_BOOL *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT_BOOL))) return E_POINTER; pthread_mutex_lock(&mu_); *v = disable_esc_ ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI flush() override
    {
        ComBox<ISequentialStream_> stm;
        std::u16string chunk_u16, enc;
        bool want_bom = false;
        pthread_mutex_lock(&mu_);
        if (out_stream_ && !buf_.empty()) {
            stm = out_stream_;
            chunk_u16.swap(buf_);
            enc = encoding_;
            want_bom = bom_;
        }
        pthread_mutex_unlock(&mu_);
        if (stm && !chunk_u16.empty()) {
            std::string data;
            if (ascii_ieq_cstr(enc, "UTF-16") || ascii_ieq_cstr(enc, "UTF-16LE")) {
                if (want_bom) { data.push_back((char)0xFF); data.push_back((char)0xFE); }
                data.append(reinterpret_cast<const char *>(chunk_u16.data()), chunk_u16.size() * sizeof(char16_t));
            } else {
                data = u16_to_utf8(chunk_u16);
            }
            if (!data.empty()) {
                ULONG wr = 0;
                return stm->ptr->Write(data.data(), (ULONG)data.size(), &wr);
            }
        }
        return S_OK;
    }
};

/* --- MXNamespaceManager (IMXNamespaceManager + tear-off IVBMXNamespaceManager) --- */

class MXNamespaceManagerObj final : public IMXNamespaceManager_ {
    class VbTearOff final : public IVBMXNamespaceManager_ {
        MXNamespaceManagerObj *p_;
    public:
        explicit VbTearOff(MXNamespaceManagerObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
        HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
        {
            return lookup_dispids(nullptr, 0, names, n, ids);
        }
        HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_allowOverride(VARIANT_BOOL f) override { return p_->putAllowOverride(f); }
        HRESULT WINAPI get_allowOverride(VARIANT_BOOL *f) override { return p_->getAllowOverride(f); }
        HRESULT WINAPI reset() override { return p_->reset(); }
        HRESULT WINAPI pushContext() override { return p_->pushContext(); }
        HRESULT WINAPI pushNodeContext(IUnknown *n, VARIANT_BOOL d) override { return p_->pushNodeContext(n, d); }
        HRESULT WINAPI popContext() override { return p_->popContext(); }
        HRESULT WINAPI declarePrefix(BSTR pfx, BSTR uri) override { return p_->declarePrefix(pfx, uri); }
        HRESULT WINAPI getDeclaredPrefixes(IDispatch **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            std::vector<std::u16string> list;
            pthread_mutex_lock(&p_->mu_);
            const auto &top = p_->stack_.back();
            list.reserve(top.size());
            for (const auto &b : top) list.push_back(b.prefix);
            pthread_mutex_unlock(&p_->mu_);
            return tt_p2_web_create_ns_prefixes(list, pp);
        }
        HRESULT WINAPI getPrefixes(BSTR uri, IDispatch **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            std::u16string u;
            if (!safe_read_wstr(uri, &u, false) || u.empty()) return E_INVALIDARG;
            std::vector<std::u16string> list;
            pthread_mutex_lock(&p_->mu_);
            for (size_t s = p_->stack_.size(); s > 0; s--) {
                for (const auto &b : p_->stack_[s - 1]) {
                    if (b.uri == u) list.push_back(b.prefix);
                }
            }
            pthread_mutex_unlock(&p_->mu_);
            return tt_p2_web_create_ns_prefixes(list, pp);
        }
        HRESULT WINAPI getURI(BSTR prefix, VARIANT *uri) override
        {
            if (!uri || !tt_mem_writable(uri, sizeof(VARIANT))) return E_POINTER;
            tt_VariantInit(uri);
            std::u16string pfx;
            if (!safe_read_wstr(prefix, &pfx, true)) return E_INVALIDARG;
            std::u16string found;
            if (!p_->lookup_uri(pfx, &found)) return S_OK;
            BSTR b = alloc_bstr(found);
            if (!b) return E_OUTOFMEMORY;
            uri->vt = VT_BSTR;
            uri->bstrVal = b;
            return S_OK;
        }
        HRESULT WINAPI getURIFromNode(BSTR strPrefix, IUnknown *, VARIANT *uri) override { return getURI(strPrefix, uri); }
    };

    struct Binding { std::u16string prefix, uri; };
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool allow_override_ = true;
    std::vector<std::vector<Binding>> stack_;
    VbTearOff vb_{ this };

    ~MXNamespaceManagerObj() { pthread_mutex_destroy(&mu_); }

    void reset_locked()
    {
        stack_.clear();
        stack_.push_back({ { u"xml", u"http://www.w3.org/XML/1998/namespace" } });
    }

    static HRESULT write_out_wstr(const std::u16string &s, WCHAR *buf, int32_t *pcch)
    {
        if (!pcch || !tt_mem_writable(pcch, sizeof(int32_t))) return E_POINTER;
        int32_t need = (int32_t)s.size();
        if (!buf) {
            *pcch = need;
            return S_OK;
        }
        int32_t cap = *pcch;
        *pcch = need;
        if (cap <= need) return (HRESULT)0x8007007A; /* ERROR_INSUFFICIENT_BUFFER */
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)(need + 1), sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
            return E_POINTER;
        if (need > 0) memcpy(buf, s.data(), (size_t)need * sizeof(WCHAR));
        buf[need] = 0;
        return S_OK;
    }

public:
    MXNamespaceManagerObj() { reset_locked(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IMXNamespaceManager_) {
            AddRef(); *out = static_cast<IMXNamespaceManager_ *>(this); return S_OK;
        }
        if (*riid == IID_IDispatch_ || *riid == IID_IVBMXNamespaceManager_) {
            AddRef(); *out = static_cast<IVBMXNamespaceManager_ *>(&vb_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI putAllowOverride(VARIANT_BOOL f) override
    {
        pthread_mutex_lock(&mu_); allow_override_ = (f != VARIANT_FALSE); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI getAllowOverride(VARIANT_BOOL *f) override
    {
        if (!f || !tt_mem_writable(f, sizeof(VARIANT_BOOL))) return E_POINTER;
        pthread_mutex_lock(&mu_); *f = allow_override_ ? VARIANT_TRUE : VARIANT_FALSE; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI reset() override
    {
        pthread_mutex_lock(&mu_); reset_locked(); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI pushContext() override
    {
        pthread_mutex_lock(&mu_);
        stack_.emplace_back();
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI pushNodeContext(IUnknown *, VARIANT_BOOL) override { return pushContext(); }
    HRESULT WINAPI popContext() override
    {
        pthread_mutex_lock(&mu_);
        if (stack_.size() <= 1) { pthread_mutex_unlock(&mu_); return E_FAIL; }
        stack_.pop_back();
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI declarePrefix(const WCHAR *prefix, const WCHAR *namespaceURI) override
    {
        std::u16string pfx, uri;
        if (!safe_read_wstr(prefix, &pfx, true) || !safe_read_wstr(namespaceURI, &uri, true)) return E_INVALIDARG;
        if (pfx == u"xml" || pfx == u"xmlns") return E_INVALIDARG;
        pthread_mutex_lock(&mu_);
        auto &top = stack_.back();
        for (auto &b : top) {
            if (b.prefix == pfx) {
                if (!allow_override_) { pthread_mutex_unlock(&mu_); return E_FAIL; }
                b.uri = std::move(uri);
                pthread_mutex_unlock(&mu_);
                return S_OK;
            }
        }
        top.push_back({ std::move(pfx), std::move(uri) });
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI getDeclaredPrefix(LONG nIndex, WCHAR *pwchPrefix, int32_t *pcchPrefix) override
    {
        if (nIndex < 0) return E_INVALIDARG;
        std::u16string found;
        pthread_mutex_lock(&mu_);
        const auto &top = stack_.back();
        if ((size_t)nIndex >= top.size()) { pthread_mutex_unlock(&mu_); return E_FAIL; }
        found = top[(size_t)nIndex].prefix;
        pthread_mutex_unlock(&mu_);
        return write_out_wstr(found, pwchPrefix, pcchPrefix);
    }
    HRESULT WINAPI getPrefix(const WCHAR *pwszNamespaceURI, LONG nIndex, WCHAR *pwchPrefix, int32_t *pcchPrefix) override
    {
        std::u16string uri;
        if (!safe_read_wstr(pwszNamespaceURI, &uri, false) || uri.empty() || nIndex < 0) return E_INVALIDARG;
        std::vector<std::u16string> matches;
        pthread_mutex_lock(&mu_);
        for (size_t s = stack_.size(); s > 0; s--) {
            for (const auto &b : stack_[s - 1]) {
                if (b.uri == uri) matches.push_back(b.prefix);
            }
        }
        pthread_mutex_unlock(&mu_);
        if ((size_t)nIndex >= matches.size()) return E_FAIL;
        return write_out_wstr(matches[(size_t)nIndex], pwchPrefix, pcchPrefix);
    }
    bool lookup_uri(const std::u16string &pfx, std::u16string *out)
    {
        bool ok = false;
        pthread_mutex_lock(&mu_);
        for (size_t s = stack_.size(); s > 0 && !ok; s--) {
            for (const auto &b : stack_[s - 1]) {
                if (b.prefix == pfx) { *out = b.uri; ok = true; break; }
            }
        }
        pthread_mutex_unlock(&mu_);
        return ok;
    }

    HRESULT WINAPI getURI(const WCHAR *pwchPrefix, IUnknown *, WCHAR *pwchUri, int32_t *pcchUri) override
    {
        std::u16string pfx;
        if (!safe_read_wstr(pwchPrefix, &pfx, true)) return E_INVALIDARG;
        std::u16string found;
        if (!lookup_uri(pfx, &found)) return S_FALSE;
        return write_out_wstr(found, pwchUri, pcchUri);
    }
};

/* --- XMLParser / XMLParser26 / XMLParser30 --- */

class XMLParserObj final : public IXMLParser_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ComBox<IUnknown> factory_;
    void *root_ = nullptr;
    ULONG flags_ = 0;
    std::u16string url_, secure_url_, err_info_;
    std::string data_;
    HRESULT last_err_ = S_OK;

    ~XMLParserObj()
    {
        ComBox<IUnknown> f; f.swap(factory_);
        pthread_mutex_destroy(&mu_);
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IXMLNodeSource_ || *riid == IID_IXMLParser_) {
            AddRef(); *out = static_cast<IXMLParser_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI SetFactory(IUnknown *f) override
    {
        ComBox<IUnknown> nb, old;
        if (f) { if (!probe_com_ptr(f)) return E_INVALIDARG; f->AddRef(); nb = adopt_com(f); }
        pthread_mutex_lock(&mu_); old.swap(factory_); factory_ = std::move(nb); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetFactory(IUnknown **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
        ComBox<IUnknown> f;
        pthread_mutex_lock(&mu_); f = factory_; pthread_mutex_unlock(&mu_);
        if (f) f->ptr->AddRef();
        *pp = f ? f->ptr : nullptr;
        return S_OK;
    }
    HRESULT WINAPI Abort(BSTR bstrErrorInfo) override
    {
        std::u16string s;
        if (!safe_read_wstr(bstrErrorInfo, &s, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); err_info_ = std::move(s); last_err_ = E_FAIL; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    ULONG WINAPI GetLineNumber() override { return 1; }
    ULONG WINAPI GetLinePosition() override { return 1; }
    ULONG WINAPI GetAbsolutePosition() override { return 0; }
    HRESULT WINAPI GetLineBuffer(const WCHAR **ppBuf, ULONG *Len, ULONG *StartPos) override
    {
        if (ppBuf && tt_mem_writable(ppBuf, sizeof(void *))) *ppBuf = nullptr;
        if (Len && tt_mem_writable(Len, sizeof(ULONG))) *Len = 0;
        if (StartPos && tt_mem_writable(StartPos, sizeof(ULONG))) *StartPos = 0;
        return S_OK;
    }
    HRESULT WINAPI GetLastError() override { pthread_mutex_lock(&mu_); HRESULT e = last_err_; pthread_mutex_unlock(&mu_); return e; }
    HRESULT WINAPI GetErrorInfo(BSTR *pErrorInfo) override
    {
        if (!pErrorInfo || !tt_mem_writable(pErrorInfo, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&mu_); std::u16string s = err_info_; pthread_mutex_unlock(&mu_);
        *pErrorInfo = alloc_bstr(s);
        return *pErrorInfo ? S_OK : E_OUTOFMEMORY;
    }
    ULONG WINAPI GetFlags() override { pthread_mutex_lock(&mu_); ULONG f = flags_; pthread_mutex_unlock(&mu_); return f; }
    HRESULT WINAPI GetURL(const WCHAR **ppBuf) override
    {
        if (!ppBuf || !tt_mem_writable(ppBuf, sizeof(void *))) return E_POINTER;
        pthread_mutex_lock(&mu_); *ppBuf = url_.empty() ? nullptr : reinterpret_cast<const WCHAR *>(url_.c_str()); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetURL(const WCHAR *base, const WCHAR *rel, BOOL) override
    {
        std::u16string b, r;
        if (!safe_read_wstr(base, &b, true) || !safe_read_wstr(rel, &r, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); url_ = r.empty() ? b : r; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Load(BOOL, IUnknown *, IUnknown *, DWORD) override { return S_OK; }
    HRESULT WINAPI SetInput(IUnknown *pStm) override
    {
        if (!probe_com_ptr(pStm)) return E_INVALIDARG;
        std::string bytes;
        HRESULT hr = tt_msxml_read_stream(pStm, &bytes);
        if (hr < 0) return hr;
        if (bytes.size() > kMaxXmlBytes) return E_OUTOFMEMORY;
        pthread_mutex_lock(&mu_); data_ = std::move(bytes); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI PushData(const char *pData, ULONG ulChars, BOOL) override
    {
        if (ulChars > 0) {
            if (ulChars > kMaxXmlBytes || !pData || !tt_mem_readable(pData, ulChars)) return E_INVALIDARG;
            pthread_mutex_lock(&mu_);
            if (ulChars > kMaxXmlBytes - data_.size()) {
                pthread_mutex_unlock(&mu_);
                return E_OUTOFMEMORY;
            }
            data_.append(pData, ulChars);
            pthread_mutex_unlock(&mu_);
        }
        return S_OK;
    }
    HRESULT WINAPI LoadDTD(const WCHAR *, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI LoadEntity(const WCHAR *, const WCHAR *, BOOL) override { return S_OK; }
    HRESULT WINAPI ParseEntity(const WCHAR *, ULONG, BOOL) override { return S_OK; }
    HRESULT WINAPI ExpandEntity(const WCHAR *, ULONG) override { return S_OK; }
    HRESULT WINAPI SetRoot(void *pRoot) override { pthread_mutex_lock(&mu_); root_ = pRoot; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI GetRoot(void **ppRoot) override
    {
        if (!ppRoot || !tt_mem_writable(ppRoot, sizeof(void *))) return E_POINTER;
        pthread_mutex_lock(&mu_); *ppRoot = root_; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Run(LONG) override { return S_OK; }
    HRESULT WINAPI GetParserState() override { return S_OK; }
    HRESULT WINAPI Suspend() override { return S_OK; }
    HRESULT WINAPI Reset() override
    {
        pthread_mutex_lock(&mu_); data_.clear(); err_info_.clear(); last_err_ = S_OK; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetFlags(ULONG iFlags) override { pthread_mutex_lock(&mu_); flags_ = iFlags; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI SetSecureBaseURL(const WCHAR *s) override
    {
        std::u16string u;
        if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); secure_url_ = std::move(u); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetSecureBaseURL(const WCHAR **ppwcBuf) override
    {
        if (!ppwcBuf || !tt_mem_writable(ppwcBuf, sizeof(void *))) return E_POINTER;
        pthread_mutex_lock(&mu_); *ppwcBuf = secure_url_.empty() ? nullptr : reinterpret_cast<const WCHAR *>(secure_url_.c_str()); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
};

/* --- XMLView --- */

class XMLViewObj final : public IPersist_ {
    LONG refs_ = 1;
    ~XMLViewObj() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IPersist_) {
            AddRef(); *out = static_cast<IPersist_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetClassID(GUID *pClassID) override
    {
        if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_POINTER;
        *pClassID = CLSID_XMLView_;
        return S_OK;
    }
};

/* --- FreeThreadedXMLHTTP60 (IXMLHTTPRequest3 : IXMLHTTPRequest2) --- */

class FreeThreadedXMLHTTP60Obj final : public IXMLHTTPRequest3_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string method_, url_;
    ComBox<IUnknown> callback_;
    ComBox<ISequentialStream_> custom_stream_;
    std::vector<std::pair<std::u16string, std::u16string>> req_headers_;
    bool opened_ = false;
    bool aborted_ = false;

    ~FreeThreadedXMLHTTP60Obj()
    {
        ComBox<IUnknown> cb; cb.swap(callback_);
        ComBox<ISequentialStream_> cs; cs.swap(custom_stream_);
        pthread_mutex_destroy(&mu_);
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IXMLHTTPRequest2_ || *riid == IID_IXMLHTTPRequest3_) {
            AddRef(); *out = static_cast<IXMLHTTPRequest3_ *>(this); return S_OK;
        }
        return tt_p2_web_xhr_callback_qi(this, *riid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI Open(const WCHAR *method, const WCHAR *url, IUnknown *callback,
                        const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *) override
    {
        std::u16string m, u;
        if (!safe_read_wstr(method, &m, false) || m.empty() || !safe_read_wstr(url, &u, false) || u.empty())
            return E_INVALIDARG;
        ComBox<IUnknown> new_cb, old_cb;
        if (callback) {
            if (!probe_com_ptr(callback)) return E_INVALIDARG;
            callback->AddRef();
            new_cb = adopt_com(callback);
        }
        pthread_mutex_lock(&mu_);
        old_cb.swap(callback_);
        callback_ = std::move(new_cb);
        method_ = std::move(m);
        url_ = std::move(u);
        opened_ = true;
        aborted_ = false;
        pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI Send(ISequentialStream_ *, ULONGLONG) override
    {
        ComBox<IUnknown> cb;
        ComBox<ISequentialStream_> cs;
        bool ok = false;
        pthread_mutex_lock(&mu_);
        ok = opened_;
        cb = callback_;
        cs = custom_stream_;
        pthread_mutex_unlock(&mu_);
        if (!ok) return E_UNEXPECTED_;
        if (cb) {
            static const WCHAR kOk[] = { 'O','K',0 };
            tt_p2_web_xhr_notify_callback(cb->ptr, static_cast<IXMLHTTPRequest3_ *>(this),
                                          200, kOk, cs ? cs->ptr : nullptr, S_OK);
        }
        return S_OK;
    }
    HRESULT WINAPI Abort() override
    {
        pthread_mutex_lock(&mu_); aborted_ = true; pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetCookie(const void *, DWORD *state) override
    {
        if (state && tt_mem_writable(state, sizeof(DWORD))) *state = 0;
        return S_OK;
    }
    HRESULT WINAPI SetCustomResponseStream(ISequentialStream_ *stream) override
    {
        ComBox<ISequentialStream_> ns, old;
        if (stream) { if (!probe_com_ptr(stream)) return E_INVALIDARG; stream->AddRef(); ns = adopt_com(stream); }
        pthread_mutex_lock(&mu_); old.swap(custom_stream_); custom_stream_ = std::move(ns); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI SetProperty(DWORD, ULONGLONG) override { return S_OK; }
    HRESULT WINAPI SetRequestHeader(const WCHAR *header, const WCHAR *value) override
    {
        std::u16string h, v;
        if (!safe_read_wstr(header, &h, false) || h.empty() || !safe_read_wstr(value, &v, true)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); req_headers_.push_back({ std::move(h), std::move(v) }); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI GetAllResponseHeaders(WCHAR **headers) override
    {
        if (!headers || !tt_mem_writable(headers, sizeof(WCHAR *))) return E_POINTER;
        static const WCHAR kEmpty[] = { 0 };
        *headers = tt_co_wcsdup(kEmpty);
        return *headers ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetCookie(const WCHAR *url, const WCHAR *, DWORD, ULONG *cookies_cnt, void **cookies) override
    {
        std::u16string u;
        if (!safe_read_wstr(url, &u, false)) return E_INVALIDARG;
        if (!cookies_cnt || !cookies || !tt_mem_writable(cookies_cnt, sizeof(ULONG)) || !tt_mem_writable(cookies, sizeof(void *)))
            return E_POINTER;
        *cookies_cnt = 0;
        *cookies = nullptr;
        return S_OK;
    }
    HRESULT WINAPI GetResponseHeader(const WCHAR *header, WCHAR **value) override
    {
        std::u16string h;
        if (!safe_read_wstr(header, &h, false)) return E_INVALIDARG;
        if (!value || !tt_mem_writable(value, sizeof(WCHAR *))) return E_POINTER;
        *value = nullptr;
        return E_NOTFOUND;
    }
    HRESULT WINAPI SetClientCertificate(DWORD, const BYTE *, const WCHAR *) override { return S_OK; }
};

/* ================================================================== 6. itss (4 classes) */

struct IITStorage_ : IUnknown {
    virtual HRESULT WINAPI StgCreateDocfile(const WCHAR *pwcsName, DWORD grfMode, DWORD reserved, IUnknown **ppstgOpen) = 0;
    virtual HRESULT WINAPI StgCreateDocfileOnILockBytes(IUnknown *plkbyt, DWORD grfMode, DWORD reserved, IUnknown **ppstgOpen) = 0;
    virtual HRESULT WINAPI StgIsStorageFile(const WCHAR *pwcsName) = 0;
    virtual HRESULT WINAPI StgIsStorageILockBytes(IUnknown *plkbyt) = 0;
    virtual HRESULT WINAPI StgOpenStorage(const WCHAR *pwcsName, IUnknown *pstgPriority, DWORD grfMode, void *snbExclude, DWORD reserved, IUnknown **ppstgOpen) = 0;
    virtual HRESULT WINAPI StgOpenStorageOnILockBytes(IUnknown *plkbyt, IUnknown *pStgPriority, DWORD grfMode, void *snbExclude, DWORD reserved, IUnknown **ppstgOpen) = 0;
    virtual HRESULT WINAPI StgSetTimes(const WCHAR *lpszName, const void *pctime, const void *patime, const void *pmtime) = 0;
    virtual HRESULT WINAPI SetControlData(void *pControlData) = 0;
    virtual HRESULT WINAPI DefaultControlData(void **ppControlData) = 0;
    virtual HRESULT WINAPI Compact(const WCHAR *pwcsName, DWORD iLev) = 0;
};

struct IInternetProtocolRoot_ : IUnknown {
    virtual HRESULT WINAPI Start(const WCHAR *szUrl, IUnknown *pOIProtSink, IUnknown *pOIBindInfo, DWORD grfPI, ULONG_PTR dwReserved) = 0;
    virtual HRESULT WINAPI Continue(void *pProtocolData) = 0;
    virtual HRESULT WINAPI Abort(HRESULT hrReason, DWORD dwOptions) = 0;
    virtual HRESULT WINAPI Terminate(DWORD dwOptions) = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI Resume() = 0;
};

struct IInternetProtocol_ : IInternetProtocolRoot_ {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) = 0;
    virtual HRESULT WINAPI LockRequest(DWORD dwOptions) = 0;
    virtual HRESULT WINAPI UnlockRequest() = 0;
};

struct IInternetProtocolInfo_ : IUnknown {
    virtual HRESULT WINAPI ParseUrl(const WCHAR *pwzUrl, DWORD ParseAction, DWORD dwParseFlags,
                                    WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI CombineUrl(const WCHAR *pwzBaseUrl, const WCHAR *pwzRelativeUrl, DWORD dwCombineFlags,
                                      WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI CompareUrl(const WCHAR *pwzUrl1, const WCHAR *pwzUrl2, DWORD dwCompareFlags) = 0;
    virtual HRESULT WINAPI QueryInfo(const WCHAR *pwzUrl, DWORD OueryOption, DWORD dwQueryFlags,
                                     void *pBuffer, DWORD cbBuffer, DWORD *pcbBuf, DWORD dwReserved) = 0;
};

class ITStorageObj final : public IITStorage_ {
    LONG refs_ = 1;
    ~ITStorageObj() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IITStorage_) {
            AddRef(); *out = static_cast<IITStorage_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI StgCreateDocfile(const WCHAR *, DWORD, DWORD, IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI StgCreateDocfileOnILockBytes(IUnknown *, DWORD, DWORD, IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI StgIsStorageFile(const WCHAR *) override { return S_FALSE; }
    HRESULT WINAPI StgIsStorageILockBytes(IUnknown *) override { return S_FALSE; }
    HRESULT WINAPI StgOpenStorage(const WCHAR *, IUnknown *, DWORD, void *, DWORD, IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI StgOpenStorageOnILockBytes(IUnknown *, IUnknown *, DWORD, void *, DWORD, IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI StgSetTimes(const WCHAR *, const void *, const void *, const void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetControlData(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI DefaultControlData(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI Compact(const WCHAR *, DWORD) override { return E_NOTIMPL; }
};

struct IClassFactory_P2_ : IUnknown {
    virtual HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

class ITSProtocolObj final : public IInternetProtocol_ {
    class InnerUnknown final : public IUnknown {
        ITSProtocolObj *p_;
    public:
        explicit InnerUnknown(ITSProtocolObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            HRESULT hr = S_OK;
            const GUID *riid = tt_refiid_ptr(iid);
            if (!probe_qi_args(riid, out, &hr)) return hr;
            if (*riid == IID_IUnknown) {
                AddRef(); *out = static_cast<IUnknown *>(this); return S_OK;
            }
            if (*riid == IID_IInternetProtocolRoot_ || *riid == IID_IInternetProtocol_) {
                p_->outer_->AddRef(); *out = static_cast<IInternetProtocol_ *>(p_); return S_OK;
            }
            if (*riid == IID_IInternetProtocolInfo_) {
                p_->outer_->AddRef(); *out = static_cast<IInternetProtocolInfo_ *>(&p_->info_); return S_OK;
            }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&p_->refs_, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&p_->refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete p_; return (ULONG)r; }
    };

    class InfoTearOff final : public IInternetProtocolInfo_ {
        ITSProtocolObj *p_;
    public:
        explicit InfoTearOff(ITSProtocolObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->outer_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->outer_->AddRef(); }
        ULONG WINAPI Release() override { return p_->outer_->Release(); }
        HRESULT WINAPI ParseUrl(const WCHAR *, DWORD, DWORD, WCHAR *, DWORD, DWORD *, DWORD) override { return INET_E_DEFAULT_ACTION_; }
        HRESULT WINAPI CombineUrl(const WCHAR *, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD *, DWORD) override { return INET_E_DEFAULT_ACTION_; }
        HRESULT WINAPI CompareUrl(const WCHAR *u1, const WCHAR *u2, DWORD) override
        {
            std::u16string a, b;
            if (!safe_read_wstr(u1, &a, false) || !safe_read_wstr(u2, &b, false)) return E_INVALIDARG;
            return (a == b) ? S_OK : S_FALSE;
        }
        HRESULT WINAPI QueryInfo(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD *, DWORD) override { return INET_E_DEFAULT_ACTION_; }
    };

    LONG refs_ = 1;
    InnerUnknown inner_{ this };
    IUnknown *outer_ = &inner_;
    InfoTearOff info_{ this };
    ~ITSProtocolObj() = default;
public:
    explicit ITSProtocolObj(IUnknown *outer = nullptr) : outer_(outer ? outer : &inner_) {}
    IUnknown *inner_unknown() { return &inner_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return outer_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return outer_->AddRef(); }
    ULONG WINAPI Release() override { return outer_->Release(); }
    HRESULT WINAPI Start(const WCHAR *, IUnknown *, IUnknown *, DWORD, ULONG_PTR) override { return INET_E_DEFAULT_ACTION_; }
    HRESULT WINAPI Continue(void *) override { return S_OK; }
    HRESULT WINAPI Abort(HRESULT, DWORD) override { return S_OK; }
    HRESULT WINAPI Terminate(DWORD) override { return S_OK; }
    HRESULT WINAPI Suspend() override { return E_NOTIMPL; }
    HRESULT WINAPI Resume() override { return E_NOTIMPL; }
    HRESULT WINAPI Read(void *, ULONG, ULONG *pcbRead) override { if (pcbRead && tt_mem_writable(pcbRead, sizeof(ULONG))) *pcbRead = 0; return S_FALSE; }
    HRESULT WINAPI Seek(int64_t, DWORD, uint64_t *) override { return E_NOTIMPL; }
    HRESULT WINAPI LockRequest(DWORD) override { return S_OK; }
    HRESULT WINAPI UnlockRequest() override { return S_OK; }
};

class ITSProtocolClassFactory final : public IClassFactory_P2_ {
    LONG refs_ = 1;
    ~ITSProtocolClassFactory() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IClassFactory_) {
            AddRef(); *out = static_cast<IClassFactory_P2_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (outer && !probe_com_ptr(outer)) return E_INVALIDARG;
        if (outer && !(*riid == IID_IUnknown)) return CLASS_E_NOAGGREGATION_;
        auto *obj = new (std::nothrow) ITSProtocolObj(outer);
        if (!obj) return E_OUTOFMEMORY;
        if (outer) {
            *out = obj->inner_unknown();
            return S_OK;
        }
        hr = obj->inner_unknown()->QueryInterface(*riid, out);
        obj->inner_unknown()->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

static HRESULT create_its_protocol_cf(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto *cf = new (std::nothrow) ITSProtocolClassFactory();
    if (!cf) return E_OUTOFMEMORY;
    HRESULT hr = cf->QueryInterface(iid, out);
    cf->Release();
    return hr;
}

class MSITStoreObj final : public IParseDisplayName_ {
    LONG refs_ = 1;
    ~MSITStoreObj() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IParseDisplayName_) {
            AddRef(); *out = static_cast<IParseDisplayName_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI ParseDisplayName(void *, WCHAR *, ULONG *pchEaten, void **ppmkOut) override
    {
        if (pchEaten && tt_mem_writable(pchEaten, sizeof(ULONG))) *pchEaten = 0;
        if (ppmkOut && tt_mem_writable(ppmkOut, sizeof(void *))) *ppmkOut = nullptr;
        return E_NOTIMPL;
    }
};

/* ================================================================== 7. hhctrl.ocx (3 classes) */

struct IHHCtrl_ : IDispatch {};

class HHCtrlObj final : public IHHCtrl_ {
    class SafetyTearOff final : public IObjectSafety_ {
        HHCtrlObj *p_;
    public:
        explicit SafetyTearOff(HHCtrlObj *p) : p_(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return p_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return p_->AddRef(); }
        ULONG WINAPI Release() override { return p_->Release(); }
        HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *s, DWORD *e) override
        {
            if (!tt_mem_readable(&riid, sizeof(GUID))) return E_INVALIDARG;
            if (!s || !e || !tt_mem_writable(s, sizeof(DWORD)) || !tt_mem_writable(e, sizeof(DWORD))) return E_POINTER;
            *s = 0x3; *e = __atomic_load_n(&p_->safety_, __ATOMIC_ACQUIRE); return S_OK;
        }
        HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD m, DWORD e) override
        {
            if (!tt_mem_readable(&riid, sizeof(GUID))) return E_INVALIDARG;
            if (m & ~0xFu) return E_FAIL;
            DWORD cur = __atomic_load_n(&p_->safety_, __ATOMIC_RELAXED);
            for (;;) {
                DWORD next = (cur & ~m) | (e & m);
                if (__atomic_compare_exchange_n(&p_->safety_, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                    break;
            }
            return S_OK;
        }
    };

    LONG refs_ = 1;
    DWORD safety_ = 0;
    SafetyTearOff safety_to_{ this };
    ~HHCtrlObj() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IHHCtrl_) {
            AddRef(); *out = static_cast<IHHCtrl_ *>(this); return S_OK;
        }
        if (*riid == IID_IObjectSafety_) {
            AddRef(); *out = static_cast<IObjectSafety_ *>(&safety_to_); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        return lookup_dispids(nullptr, 0, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
};

/* ================================================================== 8. scrobj (1 class) */

struct IGenScriptletTLib_ : IDispatch {
    virtual HRESULT WINAPI AddURL(BSTR url) = 0;
    virtual HRESULT WINAPI put_Path(BSTR path) = 0;
    virtual HRESULT WINAPI get_Path(BSTR *path) = 0;
    virtual HRESULT WINAPI put_Doc(BSTR doc) = 0;
    virtual HRESULT WINAPI get_Doc(BSTR *doc) = 0;
    virtual HRESULT WINAPI put_Name(BSTR name) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *name) = 0;
    virtual HRESULT WINAPI put_MajorVersion(WORD version) = 0;
    virtual HRESULT WINAPI get_MajorVersion(WORD *version) = 0;
    virtual HRESULT WINAPI put_MinorVersion(WORD version) = 0;
    virtual HRESULT WINAPI get_MinorVersion(WORD *version) = 0;
    virtual HRESULT WINAPI Write() = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI put_GUID(BSTR guid) = 0;
    virtual HRESULT WINAPI get_GUID(BSTR *guid) = 0;
};

class ScriptletTypeLibObj final : public IGenScriptletTLib_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string path_, doc_, name_, guid_;
    std::vector<std::u16string> urls_;
    WORD major_ = 1, minor_ = 0;
    ~ScriptletTypeLibObj() { pthread_mutex_destroy(&mu_); }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IGenScriptletTLib_) {
            AddRef(); *out = static_cast<IGenScriptletTLib_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const DispNameEntry kNames[] = {
            { "AddURL", 1 }, { "Path", 2 }, { "Write", 3 }, { "Doc", 4 }, { "Name", 5 },
            { "MajorVersion", 6 }, { "MinorVersion", 7 }, { "Reset", 8 }, { "GUID", 9 },
        };
        return lookup_dispids(kNames, 9, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI AddURL(BSTR url) override
    {
        std::u16string u;
        if (!safe_read_wstr(url, &u, false)) return E_INVALIDARG;
        pthread_mutex_lock(&mu_); urls_.push_back(std::move(u)); pthread_mutex_unlock(&mu_);
        return S_OK;
    }
    HRESULT WINAPI put_Path(BSTR s) override { std::u16string u; if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); path_ = std::move(u); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Path(BSTR *s) override { if (!s || !tt_mem_writable(s, sizeof(BSTR))) return E_POINTER; pthread_mutex_lock(&mu_); std::u16string u = path_; pthread_mutex_unlock(&mu_); *s = alloc_bstr(u); return *s ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI put_Doc(BSTR s) override { std::u16string u; if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); doc_ = std::move(u); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Doc(BSTR *s) override { if (!s || !tt_mem_writable(s, sizeof(BSTR))) return E_POINTER; pthread_mutex_lock(&mu_); std::u16string u = doc_; pthread_mutex_unlock(&mu_); *s = alloc_bstr(u); return *s ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI put_Name(BSTR s) override { std::u16string u; if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); name_ = std::move(u); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_Name(BSTR *s) override { if (!s || !tt_mem_writable(s, sizeof(BSTR))) return E_POINTER; pthread_mutex_lock(&mu_); std::u16string u = name_; pthread_mutex_unlock(&mu_); *s = alloc_bstr(u); return *s ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI put_MajorVersion(WORD v) override { pthread_mutex_lock(&mu_); major_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_MajorVersion(WORD *v) override { if (!v || !tt_mem_writable(v, sizeof(WORD))) return E_POINTER; pthread_mutex_lock(&mu_); *v = major_; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_MinorVersion(WORD v) override { pthread_mutex_lock(&mu_); minor_ = v; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_MinorVersion(WORD *v) override { if (!v || !tt_mem_writable(v, sizeof(WORD))) return E_POINTER; pthread_mutex_lock(&mu_); *v = minor_; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI Write() override { return S_OK; }
    HRESULT WINAPI Reset() override { pthread_mutex_lock(&mu_); path_.clear(); doc_.clear(); name_.clear(); guid_.clear(); urls_.clear(); major_ = 1; minor_ = 0; pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI put_GUID(BSTR s) override { std::u16string u; if (!safe_read_wstr(s, &u, true)) return E_INVALIDARG; pthread_mutex_lock(&mu_); guid_ = std::move(u); pthread_mutex_unlock(&mu_); return S_OK; }
    HRESULT WINAPI get_GUID(BSTR *s) override { if (!s || !tt_mem_writable(s, sizeof(BSTR))) return E_POINTER; pthread_mutex_lock(&mu_); std::u16string u = guid_; pthread_mutex_unlock(&mu_); *s = alloc_bstr(u); return *s ? S_OK : E_OUTOFMEMORY; }
};

/* Windows Script Component (.wsc) registration & runtime COM factory for scrobj.dll */
struct WscMember {
    std::u16string name;
    bool is_prop = false;
};

struct WscInfo {
    std::string description;
    std::string progid;
    std::string version;
    std::string classid;
    std::vector<WscMember> members;
};

static int wsc_hex_val(char16_t c)
{
    if (c >= u'0' && c <= u'9') return (int)(c - u'0');
    if (c >= u'a' && c <= u'f') return (int)(c - u'a' + 10);
    if (c >= u'A' && c <= u'F') return (int)(c - u'A' + 10);
    return -1;
}

static std::u16string wsc_percent_decode(const std::u16string &s)
{
    std::u16string out;
    out.reserve(s.size());
    std::string bytes;
    auto flush_bytes = [&]() {
        if (!bytes.empty()) {
            out += utf8_to_u16(bytes);
            bytes.clear();
        }
    };
    for (size_t i = 0; i < s.size(); ) {
        if (s[i] == u'%' && i + 2 < s.size()) {
            int hi = wsc_hex_val(s[i + 1]), lo = wsc_hex_val(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                bytes.push_back((char)((hi << 4) | lo));
                i += 3;
                continue;
            }
        }
        flush_bytes();
        out.push_back(s[i++]);
    }
    flush_bytes();
    return out;
}

static bool wsc_read_file(const std::u16string &url, std::string *out)
{
    out->clear();
    std::u16string path = url;
    bool is_file_url = false;
    if (path.size() >= 8 && ascii_ieq(path.substr(0, 8), u"file:///")) {
        path = path.substr(8);
        is_file_url = true;
    } else if (path.size() >= 7 && ascii_ieq(path.substr(0, 7), u"file://")) {
        path = path.substr(7);
        is_file_url = true;
    }
    if (is_file_url) path = wsc_percent_decode(path);
    for (char16_t &c : path) if (c == u'/') c = u'\\';
    auto create_f = lookup_fn<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("kernel32", "CreateFileW");
    auto read_f = lookup_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *)>("kernel32", "ReadFile");
    auto close_h = lookup_fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    if (!create_f || !read_f || !close_h) return false;
    HANDLE hf = create_f(reinterpret_cast<const WCHAR *>(path.c_str()), 0x80000000u /* GENERIC_READ */,
                         1u /* FILE_SHARE_READ */, nullptr, 3u /* OPEN_EXISTING */, 0x80u, nullptr);
    if (!hf || hf == (HANDLE)(intptr_t)-1) return false;
    char buf[4096];
    constexpr size_t kMaxWsc = 4u << 20;
    for (;;) {
        DWORD got = 0;
        if (!read_f(hf, buf, (DWORD)sizeof(buf), &got, nullptr) || got == 0) break;
        if (got > kMaxWsc - out->size()) { close_h(hf); out->clear(); return false; }
        out->append(buf, got);
    }
    close_h(hf);
    return !out->empty();
}

static std::string wsc_lower_ascii(const std::string &s)
{
    std::string r = s;
    for (char &c : r) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    return r;
}

static size_t wsc_find_tag_end(const std::string &xml, size_t lt)
{
    char in_q = 0;
    for (size_t i = lt + 1; i < xml.size(); ++i) {
        char c = xml[i];
        if (in_q) {
            if (c == in_q) in_q = 0;
        } else if (c == '"' || c == '\'') {
            in_q = c;
        } else if (c == '>') {
            return i;
        }
    }
    return std::string::npos;
}

static std::string wsc_get_attr(const std::string &tag, const char *attr_lower)
{
    size_t i = 0;
    if (i < tag.size() && tag[i] == '<') i++;
    while (i < tag.size() && (unsigned char)tag[i] > ' ' && tag[i] != '>' && tag[i] != '/') i++;
    while (i < tag.size()) {
        while (i < tag.size() && (unsigned char)tag[i] <= ' ') i++;
        if (i >= tag.size() || tag[i] == '>' || tag[i] == '/') break;
        size_t ns = i;
        while (i < tag.size() && (unsigned char)tag[i] > ' ' && tag[i] != '=' && tag[i] != '>' && tag[i] != '/') i++;
        std::string name = wsc_lower_ascii(tag.substr(ns, i - ns));
        while (i < tag.size() && (unsigned char)tag[i] <= ' ') i++;
        if (i >= tag.size() || tag[i] != '=') continue;
        i++;
        while (i < tag.size() && (unsigned char)tag[i] <= ' ') i++;
        if (i >= tag.size()) break;
        std::string val;
        if (tag[i] == '"' || tag[i] == '\'') {
            char q = tag[i++];
            size_t vs = i;
            size_t end = tag.find(q, vs);
            if (end == std::string::npos) return {};
            val = tag.substr(vs, end - vs);
            i = end + 1;
        } else {
            size_t vs = i;
            while (i < tag.size() && (unsigned char)tag[i] > ' ' && tag[i] != '>' && tag[i] != '/') i++;
            val = tag.substr(vs, i - vs);
        }
        if (name == attr_lower) return val;
    }
    return {};
}

static void wsc_parse(const std::string &xml, WscInfo *info)
{
    *info = WscInfo{};
    bool got_reg = false;
    bool in_public = false;
    size_t pos = 0;
    while (pos < xml.size()) {
        size_t lt = xml.find('<', pos);
        if (lt == std::string::npos) break;
        if (xml.compare(lt, 4, "<!--") == 0) {
            size_t end = xml.find("-->", lt + 4);
            if (end == std::string::npos) break;
            pos = end + 3;
            continue;
        }
        if (xml.compare(lt, 9, "<![CDATA[") == 0) {
            size_t end = xml.find("]]>", lt + 9);
            if (end == std::string::npos) break;
            pos = end + 3;
            continue;
        }
        if (xml.compare(lt, 2, "<?") == 0) {
            size_t end = xml.find("?>", lt + 2);
            if (end == std::string::npos) break;
            pos = end + 2;
            continue;
        }
        size_t gt = wsc_find_tag_end(xml, lt);
        if (gt == std::string::npos) break;
        size_t i = lt + 1;
        bool closing = false;
        if (i < gt && xml[i] == '/') { closing = true; i++; }
        size_t ns = i;
        while (i < gt && (unsigned char)xml[i] > ' ' && xml[i] != '/') i++;
        std::string tname = wsc_lower_ascii(xml.substr(ns, i - ns));
        bool self_close = (!closing && gt > lt + 1 && xml[gt - 1] == '/');
        if (!closing && tname == "registration" && !got_reg) {
            std::string tag = xml.substr(lt, gt - lt + 1);
            info->description = wsc_get_attr(tag, "description");
            info->progid = wsc_get_attr(tag, "progid");
            info->version = wsc_get_attr(tag, "version");
            info->classid = wsc_get_attr(tag, "classid");
            got_reg = true;
        } else if (tname == "public") {
            if (closing) in_public = false;
            else if (!self_close) in_public = true;
        } else if (in_public && !closing && (tname == "method" || tname == "property")) {
            std::string tag = xml.substr(lt, gt - lt + 1);
            std::string nm = wsc_get_attr(tag, "name");
            if (!nm.empty()) {
                WscMember m;
                m.name = utf8_to_u16(nm);
                m.is_prop = (tname == "property");
                info->members.push_back(std::move(m));
            }
        }
        pos = gt + 1;
    }
}

class ScriptletObj final : public IDispatchEx_ {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<WscMember> members_;
    std::vector<VARIANT> prop_vals_;

    ~ScriptletObj()
    {
        for (VARIANT &v : prop_vals_) tt_VariantClear(&v);
        pthread_mutex_destroy(&mu_);
    }
public:
    explicit ScriptletObj(std::vector<WscMember> members)
        : members_(std::move(members)), prop_vals_(members_.size())
    {
        for (VARIANT &v : prop_vals_) tt_VariantInit(&v);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IDispatch_ || *riid == IID_IDispatchEx_) {
            AddRef(); *out = static_cast<IDispatchEx_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return std_get_type_info_count(n); }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { return std_get_type_info(ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        if (!names || !ids || n == 0) return E_INVALIDARG;
        size_t names_bytes = 0, ids_bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR *), &names_bytes) || !tt_mem_readable(names, names_bytes) ||
            !tt::checked_mul((size_t)n, sizeof(DISPID), &ids_bytes) || !tt_mem_writable(ids, ids_bytes))
            return E_POINTER;
        for (UINT i = 0; i < n; i++) ids[i] = -1;
        DISPID id = -1;
        HRESULT hr = GetDispID(names[0], 0x8u /* fdexNameCaseInsensitive */, &id);
        if (hr < 0) return hr;
        ids[0] = id;
        return (n > 1) ? DISP_E_UNKNOWNNAME : S_OK;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                          VARIANT *pvarRes, EXCEPINFO *pei, UINT *) override
    {
        return InvokeEx(id, lcid, wFlags, pdp, pvarRes, pei, nullptr);
    }
    HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) override
    {
        if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
        *pid = -1;
        std::u16string nm;
        if (!safe_read_wstr(bstrName, &nm, false) || nm.empty()) return DISP_E_UNKNOWNNAME;
        bool ci = (grfdex & 0x8u /* fdexNameCaseInsensitive */) != 0;
        for (size_t i = 0; i < members_.size(); i++) {
            bool match = ci ? ascii_ieq(members_[i].name, nm) : (members_[i].name == nm);
            if (match) { *pid = (DISPID)(i + 1); return S_OK; }
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI InvokeEx(DISPID id, LCID, WORD wFlags, DISPPARAMS *pdp,
                            VARIANT *pvarRes, EXCEPINFO *, IServiceProvider_ *) override
    {
        if (id < 1 || (size_t)id > members_.size()) return DISP_E_MEMBERNOTFOUND;
        size_t idx = (size_t)(id - 1);
        const WscMember &m = members_[idx];
        if (!m.is_prop && (wFlags & DISPATCH_PROPERTYGET_) && !(wFlags & DISPATCH_METHOD_))
            return DISP_E_MEMBERNOTFOUND;
        if (pvarRes && !tt_mem_writable(pvarRes, sizeof(VARIANT))) return E_POINTER;
        if (m.is_prop && (wFlags & (DISPATCH_PROPERTYPUT_ | DISPATCH_PROPERTYPUTREF_))) {
            if (!pdp || !tt_mem_readable(pdp, sizeof(DISPPARAMS))) return DISP_E_BADPARAMCOUNT_;
            if (pdp->cArgs == 0 || !pdp->rgvarg) return DISP_E_BADPARAMCOUNT_;
            size_t vbytes = 0;
            if (!tt::checked_mul((size_t)pdp->cArgs, sizeof(VARIANT), &vbytes) || !tt_mem_readable(pdp->rgvarg, vbytes))
                return E_POINTER;
            VARIANT copy;
            tt_VariantInit(&copy);
            HRESULT hr = tt_VariantCopy(&copy, &pdp->rgvarg[0]);
            if (hr < 0) return hr;
            VARIANT old;
            pthread_mutex_lock(&mu_);
            old = prop_vals_[idx];
            prop_vals_[idx] = copy;
            pthread_mutex_unlock(&mu_);
            tt_VariantClear(&old);
            if (pvarRes) tt_VariantInit(pvarRes);
            return S_OK;
        }
        if (pvarRes) {
            tt_VariantInit(pvarRes);
            if (m.is_prop) {
                pthread_mutex_lock(&mu_);
                HRESULT hr = tt_VariantCopy(pvarRes, &prop_vals_[idx]);
                pthread_mutex_unlock(&mu_);
                if (hr < 0) return hr;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return E_NOTIMPL; }
    HRESULT WINAPI GetMemberProperties(DISPID, DWORD, DWORD *p) override { if (p && tt_mem_writable(p, sizeof(DWORD))) *p = 0; return E_NOTIMPL; }
    HRESULT WINAPI GetMemberName(DISPID id, BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER;
        *out = nullptr;
        if (id < 1 || (size_t)id > members_.size()) return DISP_E_MEMBERNOTFOUND;
        *out = alloc_bstr(members_[(size_t)(id - 1)].name);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetNextDispID(DWORD, DISPID id, DISPID *pid) override
    {
        if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
        size_t next = (id < 0) ? 0 : (size_t)id;
        if (next < members_.size()) { *pid = (DISPID)(next + 1); return S_OK; }
        *pid = -1;
        return S_FALSE;
    }
    HRESULT WINAPI GetNameSpaceParent(IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
};

class ScriptletClassFactory final : public IClassFactory_P2_ {
    LONG refs_ = 1;
    std::vector<WscMember> members_;
    ~ScriptletClassFactory() = default;
public:
    explicit ScriptletClassFactory(std::vector<WscMember> members) : members_(std::move(members)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IClassFactory_) {
            AddRef(); *out = static_cast<IClassFactory_P2_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (outer) return CLASS_E_NOAGGREGATION_;
        auto *obj = new (std::nothrow) ScriptletObj(members_);
        if (!obj) return E_OUTOFMEMORY;
        hr = obj->QueryInterface(*riid, out);
        obj->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

static bool scrobj_reg_set_default(const std::u16string &subkey, const std::u16string &val)
{
    auto create_k = lookup_fn<LONG (WINAPI *)(void *, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, void **, DWORD *)>("advapi32", "RegCreateKeyExW");
    auto set_v = lookup_fn<LONG (WINAPI *)(void *, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)>("advapi32", "RegSetValueExW");
    auto close_k = lookup_fn<LONG (WINAPI *)(void *)>("advapi32", "RegCloseKey");
    if (!create_k || !set_v || !close_k) return false;
    void *hk = nullptr;
    LONG r = create_k((void *)(intptr_t)(LONG)0x80000000 /* HKEY_CLASSES_ROOT */,
                      reinterpret_cast<const WCHAR *>(subkey.c_str()), 0, nullptr, 0,
                      0x20006u /* KEY_WRITE */, nullptr, &hk, nullptr);
    if (r != 0 || !hk) return false;
    DWORD cb = (DWORD)((val.size() + 1) * sizeof(WCHAR));
    r = set_v(hk, nullptr, 0, 1u /* REG_SZ */, reinterpret_cast<const BYTE *>(val.c_str()), cb);
    close_k(hk);
    return r == 0;
}

static void scrobj_reg_delete_tree(const std::u16string &subkey)
{
    auto del_t = lookup_fn<LONG (WINAPI *)(void *, const WCHAR *)>("advapi32", "RegDeleteTreeW");
    auto del_k = lookup_fn<LONG (WINAPI *)(void *, const WCHAR *)>("advapi32", "RegDeleteKeyW");
    void *hkcr = (void *)(intptr_t)(LONG)0x80000000;
    if (del_t) del_t(hkcr, reinterpret_cast<const WCHAR *>(subkey.c_str()));
    if (del_k) del_k(hkcr, reinterpret_cast<const WCHAR *>(subkey.c_str()));
}

static bool wsc_is_valid_braced_guid(const std::string &s)
{
    if (s.size() != 38 || s[0] != '{' || s[37] != '}') return false;
    for (size_t i = 1; i < 37; ++i) {
        if (i == 9 || i == 14 || i == 19 || i == 24) {
            if (s[i] != '-') return false;
        } else if (wsc_hex_val((unsigned char)s[i]) < 0) {
            return false;
        }
    }
    return true;
}

static bool wsc_is_valid_progid(const std::string &s)
{
    if (s.empty() || s.size() > 128) return false;
    unsigned char c0 = (unsigned char)s[0];
    if (!((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z'))) return false;
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
        if (c == '.' && i + 1 < s.size() && s[i + 1] == '.') return false;
    }
    std::string low = wsc_lower_ascii(s);
    static const char *const kReserved[] = {
        "clsid", "interface", "typelib", "appid", "component categories",
        "mime", "protocols", "wow6432node", "sysfileassoc", "systemfileassociations",
        "directory", "drive", "folder", "allfilesystemobjects", "unknown",
        "applications", "installer", "licenses", "mediatype", "directshow",
        "record", "file", "http", "https", "ftp", "mailto"
    };
    for (const char *r : kReserved) if (low == r) return false;
    return true;
}

static bool wsc_is_valid_version(const std::string &s)
{
    if (s.empty() || s.size() > 32) return false;
    unsigned char c0 = (unsigned char)s[0];
    if (!((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9'))) return false;
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
        if (c == '.' && i + 1 < s.size() && s[i + 1] == '.') return false;
    }
    return true;
}

static HRESULT scrobj_dll_install(BOOL bInstall, LPCWSTR pszCmdLine)
{
    std::u16string cmd;
    if (!safe_read_wstr(pszCmdLine, &cmd, true)) return E_INVALIDARG;
    if (cmd.empty()) return S_OK;
    std::string xml;
    if (!wsc_read_file(cmd, &xml)) return E_FAIL;
    WscInfo info;
    wsc_parse(xml, &info);
    if (!wsc_is_valid_braced_guid(info.classid)) return E_FAIL;
    if (!info.progid.empty() && !wsc_is_valid_progid(info.progid)) return E_INVALIDARG;
    if (!info.version.empty() && !wsc_is_valid_version(info.version)) return E_INVALIDARG;
    std::u16string clsid = utf8_to_u16(info.classid);
    std::u16string desc = utf8_to_u16(info.description);
    std::u16string progid = utf8_to_u16(info.progid);
    std::u16string ver = utf8_to_u16(info.version);
    std::u16string ver_progid = (!progid.empty() && !ver.empty()) ? (progid + u"." + ver) : progid;
    std::u16string clsid_key = u"CLSID\\" + clsid;
    if (bInstall) {
        if (!scrobj_reg_set_default(clsid_key, desc)) return E_ACCESSDENIED_;
        scrobj_reg_set_default(clsid_key + u"\\InprocServer32", u"C:\\windows\\system32\\scrobj.dll");
        scrobj_reg_set_default(clsid_key + u"\\ScriptletURL", cmd);
        if (!progid.empty()) {
            scrobj_reg_set_default(clsid_key + u"\\ProgID", ver_progid);
            scrobj_reg_set_default(clsid_key + u"\\VersionIndependentProgID", progid);
            scrobj_reg_set_default(progid, desc);
            scrobj_reg_set_default(progid + u"\\CLSID", clsid);
            if (!ver.empty()) {
                scrobj_reg_set_default(ver_progid, desc);
                scrobj_reg_set_default(ver_progid + u"\\CLSID", clsid);
            }
        }
    } else {
        scrobj_reg_delete_tree(clsid_key);
        if (!progid.empty()) {
            scrobj_reg_delete_tree(progid);
            if (!ver.empty()) scrobj_reg_delete_tree(ver_progid);
        }
    }
    return S_OK;
}

static HRESULT scrobj_get_scriptlet_cf(const GUID &clsid, const GUID &iid, void **out)
{
    char gbuf[64];
    snprintf(gbuf, sizeof(gbuf), "CLSID\\{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}\\ScriptletURL",
             (unsigned)clsid.d1, (unsigned)clsid.d2, (unsigned)clsid.d3,
             (unsigned)clsid.d4[0], (unsigned)clsid.d4[1], (unsigned)clsid.d4[2], (unsigned)clsid.d4[3],
             (unsigned)clsid.d4[4], (unsigned)clsid.d4[5], (unsigned)clsid.d4[6], (unsigned)clsid.d4[7]);
    std::u16string key = ascii_to_u16(gbuf);
    auto open_k = lookup_fn<LONG (WINAPI *)(void *, const WCHAR *, DWORD, DWORD, void **)>("advapi32", "RegOpenKeyExW");
    auto query_v = lookup_fn<LONG (WINAPI *)(void *, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("advapi32", "RegQueryValueExW");
    auto close_k = lookup_fn<LONG (WINAPI *)(void *)>("advapi32", "RegCloseKey");
    if (!open_k || !query_v || !close_k) return CLASS_E_CLASSNOTAVAILABLE_;
    void *hk = nullptr;
    if (open_k((void *)(intptr_t)(LONG)0x80000000, reinterpret_cast<const WCHAR *>(key.c_str()), 0, 0x20019u /* KEY_READ */, &hk) != 0 || !hk)
        return CLASS_E_CLASSNOTAVAILABLE_;
    WCHAR url[1024] = {};
    DWORD type = 0, cb = sizeof(url) - sizeof(WCHAR);
    LONG r = query_v(hk, nullptr, nullptr, &type, reinterpret_cast<BYTE *>(url), &cb);
    close_k(hk);
    if (r != 0 || (type != 1u && type != 2u)) return CLASS_E_CLASSNOTAVAILABLE_;
    if (cb > sizeof(url) - sizeof(WCHAR)) cb = sizeof(url) - sizeof(WCHAR);
    url[cb / sizeof(WCHAR)] = 0;
    std::string xml;
    if (!wsc_read_file(std::u16string(reinterpret_cast<const char16_t *>(url)), &xml))
        return CLASS_E_CLASSNOTAVAILABLE_;
    WscInfo info;
    wsc_parse(xml, &info);
    auto *cf = new (std::nothrow) ScriptletClassFactory(std::move(info.members));
    if (!cf) return E_OUTOFMEMORY;
    HRESULT hr = cf->QueryInterface(iid, out);
    cf->Release();
    return hr;
}

/* ================================================================== 9. infosoft (1 class) */

struct TEXT_SOURCE_ {
    HRESULT (WINAPI *pfnFillTextBuffer)(TEXT_SOURCE_ *);
    const WCHAR *awcBuffer;
    ULONG iEnd;
    ULONG iCur;
};

struct IWordSink_ : IUnknown {
    virtual HRESULT WINAPI PutWord(ULONG cwc, const WCHAR *pwcInBuf, ULONG cwcSrcLen, ULONG cwcSrcPos) = 0;
    virtual HRESULT WINAPI PutAltWord(ULONG cwc, const WCHAR *pwcInBuf, ULONG cwcSrcLen, ULONG cwcSrcPos) = 0;
    virtual HRESULT WINAPI StartAltPhrase() = 0;
    virtual HRESULT WINAPI EndAltPhrase() = 0;
    virtual HRESULT WINAPI PutBreak(DWORD breakType) = 0;
};

struct IWordBreaker_ : IUnknown {
    virtual HRESULT WINAPI Init(BOOL fQuery, ULONG ulMaxTokenSize, BOOL *pfLicense) = 0;
    virtual HRESULT WINAPI BreakText(TEXT_SOURCE_ *pTextSource, IWordSink_ *pWordSink, IUnknown *pPhraseSink) = 0;
    virtual HRESULT WINAPI ComposePhrase(const WCHAR *pwcNoun, ULONG cwcNoun, const WCHAR *pwcModifier, ULONG cwcModifier,
                                         ULONG ulAttachmentType, WCHAR *pwcPhrase, ULONG *pcwcPhrase) = 0;
    virtual HRESULT WINAPI GetLicenseToUse(const WCHAR **ppwcsLicense) = 0;
};

class NeutralWordBreakerObj final : public IWordBreaker_ {
    LONG refs_ = 1;
    ULONG max_tok_ = 128;
    ~NeutralWordBreakerObj() = default;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = S_OK;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!probe_qi_args(riid, out, &hr)) return hr;
        if (*riid == IID_IUnknown || *riid == IID_IWordBreaker_) {
            AddRef(); *out = static_cast<IWordBreaker_ *>(this); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }

    HRESULT WINAPI Init(BOOL, ULONG ulMaxTokenSize, BOOL *pfLicense) override
    {
        if (!pfLicense || !tt_mem_writable(pfLicense, sizeof(BOOL))) return E_POINTER;
        ULONG tok = ulMaxTokenSize ? ulMaxTokenSize : 128;
        if (tok > kMaxGuestStr) tok = (ULONG)kMaxGuestStr;
        __atomic_store_n(&max_tok_, tok, __ATOMIC_RELEASE);
        *pfLicense = FALSE;
        return S_OK;
    }
    HRESULT WINAPI BreakText(TEXT_SOURCE_ *ts, IWordSink_ *ws, IUnknown *) override
    {
        if (!ts || !tt_mem_writable(ts, sizeof(TEXT_SOURCE_))) return E_INVALIDARG;
        if (!ws) return S_OK;
        if (!probe_com_vtable(ws, 4)) return E_INVALIDARG;
        ULONG max_tok = __atomic_load_n(&max_tok_, __ATOMIC_ACQUIRE);
        if (max_tok == 0) max_tok = 128;
        for (int refills = 0; refills < 65536; refills++) {
            while (ts->iCur < ts->iEnd) {
                if (!ts->awcBuffer) return S_OK;
                size_t cur_off = 0;
                uintptr_t start_addr = 0;
                if (!tt::checked_mul((size_t)ts->iCur, sizeof(WCHAR), &cur_off) ||
                    !tt::checked_add((uintptr_t)ts->awcBuffer, cur_off, &start_addr))
                    return E_INVALIDARG;
                size_t avail = (size_t)(ts->iEnd - ts->iCur);
                if (avail > kMaxGuestStr) avail = kMaxGuestStr;
                size_t bytes = 0;
                if (!tt::checked_mul(avail, sizeof(WCHAR), &bytes) ||
                    !tt_mem_readable(reinterpret_cast<const void *>(start_addr), bytes))
                    return E_INVALIDARG;
                ULONG limit = ts->iCur + (ULONG)avail;
                ULONG cur = ts->iCur;
                while (cur < limit && (ts->awcBuffer[cur] <= ' ' || ts->awcBuffer[cur] == ',' || ts->awcBuffer[cur] == '.'))
                    cur++;
                ULONG start = cur;
                while (cur < limit && ts->awcBuffer[cur] > ' ' && ts->awcBuffer[cur] != ',' && ts->awcBuffer[cur] != '.' &&
                       (cur - start) < max_tok)
                    cur++;
                ts->iCur = cur;
                if (cur > start) {
                    HRESULT hr = ws->PutWord(cur - start, ts->awcBuffer + start, cur - start, start);
                    if (hr < 0) return hr;
                }
            }
            if (!ts->pfnFillTextBuffer || !tt_mem_readable(reinterpret_cast<const void *>(ts->pfnFillTextBuffer), 1))
                break;
            HRESULT fhr = ts->pfnFillTextBuffer(ts);
            if (fhr != S_OK || ts->iCur >= ts->iEnd) break;
        }
        return S_OK;
    }
    HRESULT WINAPI ComposePhrase(const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG, WCHAR *, ULONG *pcwcPhrase) override
    {
        if (pcwcPhrase && tt_mem_writable(pcwcPhrase, sizeof(ULONG))) *pcwcPhrase = 0;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetLicenseToUse(const WCHAR **ppwcsLicense) override
    {
        if (!ppwcsLicense || !tt_mem_writable(ppwcsLicense, sizeof(void *))) return E_POINTER;
        static const WCHAR kLic[] = { 'M','i','c','r','o','s','o','f','t',' ','N','e','u','t','r','a','l',' ','W','o','r','d',' ','B','r','e','a','k','e','r',0 };
        *ppwcsLicense = kLic;
        return S_OK;
    }
};

/* ================================================================== 10. Factories & DLL exports */

template <typename T>
static HRESULT create_simple(const GUID &iid, void **out)
{
    T *obj = new (std::nothrow) T();
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

static void ensure_dll_loaded(const char *dll)
{
    DWORD saved_err = tt_get_last_error();
    auto gmh = lookup_fn<HMODULE (WINAPI *)(const char *)>("kernel32", "GetModuleHandleA");
    if (!gmh || !gmh(dll)) {
        auto ll = lookup_fn<HMODULE (WINAPI *)(const char *)>("kernel32", "LoadLibraryA");
        if (ll) (void)ll(dll);
    }
    tt_set_last_error(saved_err);
}
static void ensure_scrrun_loaded() { ensure_dll_loaded("scrrun.dll"); }

template <class T>
static HRESULT create_scrrun(const GUID &iid, void **out)
{
    ensure_scrrun_loaded();
    return create_simple<T>(iid, out);
}

template <class T>
static HRESULT create_vbscript_obj(const GUID &iid, void **out)
{
    ensure_dll_loaded("vbscript.dll");
    return create_simple<T>(iid, out);
}

static HRESULT create_text_stream_empty(const GUID &iid, void **out)
{
    ensure_scrrun_loaded();
    FileTextStreamObj *obj = new (std::nothrow) FileTextStreamObj((HANDLE)(LONG_PTR)-1, 1, false, false);
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
static HRESULT create_drive_default(const GUID &iid, void **out)
{
    ensure_scrrun_loaded();
    DriveObj *obj = new (std::nothrow) DriveObj(u"C:\\");
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
static HRESULT create_file_empty(const GUID &iid, void **out)
{
    ensure_scrrun_loaded();
    FileObj *obj = new (std::nothrow) FileObj(std::u16string());
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
static HRESULT create_files_empty(const GUID &iid, void **out)
{
    ensure_scrrun_loaded();
    FileCollectionObj *obj = new (std::nothrow) FileCollectionObj(std::u16string());
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
static HRESULT create_folder_empty(const GUID &iid, void **out)
{
    ensure_scrrun_loaded();
    FolderObj *obj = new (std::nothrow) FolderObj(std::u16string());
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
static HRESULT create_folders_empty(const GUID &iid, void **out)
{
    ensure_scrrun_loaded();
    FolderCollectionObj *obj = new (std::nothrow) FolderCollectionObj(std::u16string());
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
static HRESULT create_vbscript(const GUID &iid, void **out)
{
    ensure_dll_loaded("vbscript.dll");
    ActiveScriptEngineObj *obj = new (std::nothrow) ActiveScriptEngineObj("VBScript");
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
static HRESULT create_jscript(const GUID &iid, void **out)
{
    ensure_dll_loaded("jscript.dll");
    ActiveScriptEngineObj *obj = new (std::nothrow) ActiveScriptEngineObj("JScript");
    if (!obj) { if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr; return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
static HRESULT create_mx_xml_writer(const GUID &iid, void **out)
{
    MXWriterObj *obj = new MXWriterObj(false);
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
static HRESULT create_mx_html_writer(const GUID &iid, void **out)
{
    MXWriterObj *obj = new MXWriterObj(true);
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
template <bool ProhibitDtd>
static HRESULT create_sax_reader(const GUID &iid, void **out)
{
    SAXXMLReaderObj *obj = new SAXXMLReaderObj(ProhibitDtd);
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

static HRESULT dll_get_class_object_checked(const GUID *const *list, size_t n,
                                            const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    for (size_t i = 0; i < n; i++) {
        if (*rclsid == *list[i]) return tt_com_builtin_class_object(*rclsid, *riid, ppv);
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

} // namespace tt_p2_web_script

/* ---- Register all 59 COM classes ---- */

using namespace tt_p2_web_script;

/* scrrun (10) */
TT_COM_CLASS(scrrun_Dictionary,        CLSID_Dictionary_,        create_scrrun<DictionaryObj>);
TT_COM_CLASS(scrrun_FileSystemObject,  CLSID_FileSystemObject_,  create_scrrun<FileSystemObjectObj>);
TT_COM_CLASS(scrrun_TextStream,        CLSID_TextStream_,        create_text_stream_empty);
TT_COM_CLASS(scrrun_Drive,             CLSID_Drive_,             create_drive_default);
TT_COM_CLASS(scrrun_Drives,            CLSID_Drives_,            create_scrrun<DriveCollectionObj>);
TT_COM_CLASS(scrrun_File,              CLSID_File_,              create_file_empty);
TT_COM_CLASS(scrrun_Files,             CLSID_Files_,             create_files_empty);
TT_COM_CLASS(scrrun_Folder,            CLSID_Folder_,            create_folder_empty);
TT_COM_CLASS(scrrun_Folders,           CLSID_Folders_,           create_folders_empty);
TT_COM_CLASS(scrrun_Encoder,           CLSID_Encoder_,           create_scrrun<ScriptEncoderObj>);

/* wshom.ocx (5) */
TT_COM_CLASS(wshom_WshShell,           CLSID_WshShell_,          create_simple<WshShellObj>);
TT_COM_CLASS(wshom_IWshShell_Class,    CLSID_IWshShell_Class_,   create_simple<WshShellObj>);
TT_COM_CLASS(wshom_WshNetwork,         CLSID_WshNetwork_,        create_simple<WshNetworkObj>);
TT_COM_CLASS(wshom_IWshNetwork_Class,  CLSID_IWshNetwork_Class_, create_simple<WshNetworkObj>);
TT_COM_CLASS(wshom_WshExec,            CLSID_WshExec_,           create_simple<WshExecObj>);

/* vbscript (7) */
TT_COM_CLASS(vbscript_VBScript,        CLSID_VBScript_,          create_vbscript);
TT_COM_CLASS(vbscript_VBScriptAuthor,  CLSID_VBScriptAuthor_,    create_vbscript);
TT_COM_CLASS(vbscript_VBScriptEncode,  CLSID_VBScriptEncode_,    create_vbscript);
TT_COM_CLASS(vbscript_VBScriptRegExp,  CLSID_VBScriptRegExp_,    create_vbscript_obj<RegExpObj>);
TT_COM_CLASS(vbscript_Match,           CLSID_Match_,             create_vbscript_obj<MatchObj>);
TT_COM_CLASS(vbscript_MatchCollection, CLSID_MatchCollection_,   create_vbscript_obj<MatchCollectionObj>);
TT_COM_CLASS(vbscript_SubMatches,      CLSID_SubMatches_,        create_vbscript_obj<SubMatchesObj>);

/* jscript (3) */
TT_COM_CLASS(jscript_JScript,          CLSID_JScript_,           create_jscript);
TT_COM_CLASS(jscript_JScriptAuthor,    CLSID_JScriptAuthor_,     create_jscript);
TT_COM_CLASS(jscript_JScriptEncode,    CLSID_JScriptEncode_,     create_jscript);

/* msscript.ocx (6) */
TT_COM_CLASS(msscript_ScriptControl,   CLSID_ScriptControl_,     create_simple<ScriptControlObj>);
TT_COM_CLASS(msscript_Module,          CLSID_ScriptModule_,      create_simple<ScriptModuleObj>);
TT_COM_CLASS(msscript_Modules,         CLSID_ScriptModules_,     create_simple<ScriptModuleCollectionObj>);
TT_COM_CLASS(msscript_Procedure,       CLSID_ScriptProcedure_,   create_simple<ScriptProcedureObj>);
TT_COM_CLASS(msscript_Procedures,      CLSID_ScriptProcedures_,  create_simple<ScriptProcedureCollectionObj>);
TT_COM_CLASS(msscript_Error,           CLSID_ScriptError_,       create_simple<ScriptErrorObj>);

/* msxml3 (13) */
TT_COM_CLASS(msxml3_MXHTMLWriter,      CLSID_MXHTMLWriter_,      create_mx_html_writer);
TT_COM_CLASS(msxml3_MXHTMLWriter30,    CLSID_MXHTMLWriter30_,    create_mx_html_writer);
TT_COM_CLASS(msxml3_MXNamespaceMgr,    CLSID_MXNamespaceManager_,create_simple<MXNamespaceManagerObj>);
TT_COM_CLASS(msxml3_MXXMLWriter,       CLSID_MXXMLWriter_,       create_mx_xml_writer);
TT_COM_CLASS(msxml3_MXXMLWriter30,     CLSID_MXXMLWriter30_,     create_mx_xml_writer);
TT_COM_CLASS(msxml3_SAXAttributes,     CLSID_SAXAttributes_,     create_simple<SAXAttributesObj>);
TT_COM_CLASS(msxml3_SAXAttributes30,   CLSID_SAXAttributes30_,   create_simple<SAXAttributesObj>);
TT_COM_CLASS(msxml3_SAXXMLReader,      CLSID_SAXXMLReader_,      create_sax_reader<false>);
TT_COM_CLASS(msxml3_SAXXMLReader30,    CLSID_SAXXMLReader30_,    create_sax_reader<false>);
TT_COM_CLASS(msxml3_XMLParser,         CLSID_XMLParser_,         create_simple<XMLParserObj>);
TT_COM_CLASS(msxml3_XMLParser26,       CLSID_XMLParser26_,       create_simple<XMLParserObj>);
TT_COM_CLASS(msxml3_XMLParser30,       CLSID_XMLParser30_,       create_simple<XMLParserObj>);
TT_COM_CLASS(msxml3_XMLView,           CLSID_XMLView_,           tt_p2_mshtml_create_xmlview);

/* msxml6 (6) */
TT_COM_CLASS(msxml6_FTXMLHTTP60,       CLSID_FreeThreadedXMLHTTP60_, create_simple<FreeThreadedXMLHTTP60Obj>);
TT_COM_CLASS(msxml6_MXHTMLWriter60,    CLSID_MXHTMLWriter60_,        create_mx_html_writer);
TT_COM_CLASS(msxml6_MXNamespaceMgr60,  CLSID_MXNamespaceManager60_,  create_simple<MXNamespaceManagerObj>);
TT_COM_CLASS(msxml6_MXXMLWriter60,     CLSID_MXXMLWriter60_,         create_mx_xml_writer);
TT_COM_CLASS(msxml6_SAXAttributes60,   CLSID_SAXAttributes60_,       create_simple<SAXAttributesObj>);
TT_COM_CLASS(msxml6_SAXXMLReader60,    CLSID_SAXXMLReader60_,        create_sax_reader<true>);

/* itss (4) */
TT_COM_CLASS(itss_ITSProtocol,         CLSID_ITSProtocol_,       create_simple<ITSProtocolObj>);
TT_COM_CLASS(itss_ITStorage,           CLSID_ITStorage_,         create_simple<ITStorageObj>);
TT_COM_CLASS(itss_MSFSStore,           CLSID_MSFSStore_,         create_simple<MSITStoreObj>);
TT_COM_CLASS(itss_MSITStore,           CLSID_MSITStore_,         create_simple<MSITStoreObj>);

/* hhctrl.ocx (3) */
TT_COM_CLASS(hhctrl_HHCtrl,            CLSID_HHCtrl_,            create_simple<HHCtrlObj>);
TT_COM_CLASS(hhctrl_OldHHCtrl1,        CLSID_OldHHCtrl1_,        create_simple<HHCtrlObj>);
TT_COM_CLASS(hhctrl_OldHHCtrl2,        CLSID_OldHHCtrl2_,        create_simple<HHCtrlObj>);

/* scrobj (1) */
TT_COM_CLASS(scrobj_TypeLib,           CLSID_ScriptletTypeLib_,  create_simple<ScriptletTypeLibObj>);

/* infosoft (1) */
TT_COM_CLASS(infosoft_wb_Neutral,      CLSID_wb_Neutral_,        create_simple<NeutralWordBreakerObj>);

/* ---- ProgID registration ---- */

__attribute__((constructor)) static void p2_web_script_progids(void)
{
    tt_com_register_progid("Scripting.Dictionary", &CLSID_Dictionary_);
    tt_com_register_progid("Scripting.FileSystemObject", &CLSID_FileSystemObject_);
    tt_com_register_progid("Scripting.Encoder", &CLSID_Encoder_);
    tt_com_register_progid("WScript.Shell", &CLSID_WshShell_);
    tt_com_register_progid("WScript.Shell.1", &CLSID_WshShell_);
    tt_com_register_progid("WScript.Network", &CLSID_WshNetwork_);
    tt_com_register_progid("WScript.Network.1", &CLSID_WshNetwork_);
    tt_com_register_progid("VBScript", &CLSID_VBScript_);
    tt_com_register_progid("VBScript.Encode", &CLSID_VBScriptEncode_);
    tt_com_register_progid("VBScript.RegExp", &CLSID_VBScriptRegExp_);
    tt_com_register_progid("JScript", &CLSID_JScript_);
    tt_com_register_progid("JScript.Encode", &CLSID_JScriptEncode_);
    tt_com_register_progid("MSScriptControl.ScriptControl", &CLSID_ScriptControl_);
    tt_com_register_progid("MSScriptControl.ScriptControl.1", &CLSID_ScriptControl_);
    tt_com_register_progid("Msxml2.SAXXMLReader", &CLSID_SAXXMLReader_);
    tt_com_register_progid("Msxml2.SAXXMLReader.3.0", &CLSID_SAXXMLReader30_);
    tt_com_register_progid("Msxml2.SAXXMLReader.6.0", &CLSID_SAXXMLReader60_);
    tt_com_register_progid("Msxml2.MXXMLWriter", &CLSID_MXXMLWriter_);
    tt_com_register_progid("Msxml2.MXXMLWriter.3.0", &CLSID_MXXMLWriter30_);
    tt_com_register_progid("Msxml2.MXXMLWriter.6.0", &CLSID_MXXMLWriter60_);
    tt_com_register_progid("Msxml2.MXHTMLWriter", &CLSID_MXHTMLWriter_);
    tt_com_register_progid("Msxml2.MXHTMLWriter.3.0", &CLSID_MXHTMLWriter30_);
    tt_com_register_progid("Msxml2.MXHTMLWriter.6.0", &CLSID_MXHTMLWriter60_);
    tt_com_register_progid("Msxml2.MXNamespaceManager", &CLSID_MXNamespaceManager_);
    tt_com_register_progid("Msxml2.MXNamespaceManager.6.0", &CLSID_MXNamespaceManager60_);
    tt_com_register_progid("Msxml2.SAXAttributes", &CLSID_SAXAttributes_);
    tt_com_register_progid("Msxml2.SAXAttributes.3.0", &CLSID_SAXAttributes30_);
    tt_com_register_progid("Msxml2.SAXAttributes.6.0", &CLSID_SAXAttributes60_);
    tt_com_register_progid("Msxml2.FreeThreadedXMLHTTP.6.0", &CLSID_FreeThreadedXMLHTTP60_);
    tt_com_register_progid("Msxml2.XMLParser", &CLSID_XMLParser_);
    tt_com_register_progid("Msxml2.XMLParser.2.6", &CLSID_XMLParser26_);
    tt_com_register_progid("Msxml2.XMLParser.3.0", &CLSID_XMLParser30_);
    tt_com_register_progid("MSITFS", &CLSID_MSITStore_);
    tt_com_register_progid("MSITFS1.0", &CLSID_MSITStore_);
    tt_com_register_class_object(&CLSID_ITSProtocol_, create_its_protocol_cf);
    tt_com_register_progid("Internet.HHCtrl", &CLSID_HHCtrl_);
    tt_com_register_progid("Internet.HHCtrl.1", &CLSID_HHCtrl_);
    tt_com_register_progid("Scriptlet.TypeLib", &CLSID_ScriptletTypeLib_);
}

/* ---- Per-DLL exports ---- */

static WINAPI HRESULT tt_p2ws_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_p2ws_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_p2ws_DllUnregisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_p2ws_DllInstall(BOOL, LPCWSTR) { return S_OK; }
static WINAPI BOOL    tt_p2ws_DllMain(HINSTANCE, DWORD, void *) { return TRUE; }
static WINAPI HRESULT tt_msscript_DLLGetDocumentation(void *, void *, DWORD, DWORD, BSTR *pbstr_out)
{
    if (!pbstr_out || !tt_mem_writable(pbstr_out, sizeof(BSTR))) return E_POINTER;
    *pbstr_out = nullptr;
    return TYPE_E_ELEMENTNOTFOUND_;
}

static WINAPI HRESULT tt_scrrun_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = {
        &CLSID_Dictionary_, &CLSID_FileSystemObject_, &CLSID_TextStream_, &CLSID_Drive_, &CLSID_Drives_,
        &CLSID_File_, &CLSID_Files_, &CLSID_Folder_, &CLSID_Folders_, &CLSID_Encoder_,
    };
    return dll_get_class_object_checked(kList, sizeof(kList) / sizeof(kList[0]), clsid, iid, out);
}

static WINAPI HRESULT tt_wshom_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = {
        &CLSID_WshShell_, &CLSID_IWshShell_Class_, &CLSID_WshNetwork_, &CLSID_IWshNetwork_Class_, &CLSID_WshExec_,
    };
    return dll_get_class_object_checked(kList, sizeof(kList) / sizeof(kList[0]), clsid, iid, out);
}

static WINAPI HRESULT tt_vbscript_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = {
        &CLSID_VBScript_, &CLSID_VBScriptAuthor_, &CLSID_VBScriptEncode_,
        &CLSID_VBScriptRegExp_, &CLSID_Match_, &CLSID_MatchCollection_, &CLSID_SubMatches_,
    };
    return dll_get_class_object_checked(kList, sizeof(kList) / sizeof(kList[0]), clsid, iid, out);
}

static WINAPI HRESULT tt_jscript_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = { &CLSID_JScript_, &CLSID_JScriptAuthor_, &CLSID_JScriptEncode_ };
    return dll_get_class_object_checked(kList, sizeof(kList) / sizeof(kList[0]), clsid, iid, out);
}

static WINAPI HRESULT tt_msscript_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = {
        &CLSID_ScriptControl_, &CLSID_ScriptModule_, &CLSID_ScriptModules_,
        &CLSID_ScriptProcedure_, &CLSID_ScriptProcedures_, &CLSID_ScriptError_,
    };
    return dll_get_class_object_checked(kList, sizeof(kList) / sizeof(kList[0]), clsid, iid, out);
}

static WINAPI HRESULT tt_itss_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = {
        &CLSID_ITSProtocol_, &CLSID_ITStorage_, &CLSID_MSFSStore_, &CLSID_MSITStore_,
    };
    return dll_get_class_object_checked(kList, sizeof(kList) / sizeof(kList[0]), clsid, iid, out);
}

static WINAPI HRESULT tt_hhctrl_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = { &CLSID_HHCtrl_, &CLSID_OldHHCtrl1_, &CLSID_OldHHCtrl2_ };
    return dll_get_class_object_checked(kList, sizeof(kList) / sizeof(kList[0]), clsid, iid, out);
}

static WINAPI HRESULT tt_scrobj_DllInstall(BOOL bInstall, LPCWSTR pszCmdLine)
{
    return scrobj_dll_install(bInstall, pszCmdLine);
}

static WINAPI HRESULT tt_scrobj_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    if (!clsid || !iid || !tt_mem_readable(clsid, sizeof(GUID)) || !tt_mem_readable(iid, sizeof(GUID)))
        return E_INVALIDARG;
    if (*clsid == CLSID_ScriptletTypeLib_)
        return tt_com_builtin_class_object(*clsid, *iid, out);
    return scrobj_get_scriptlet_cf(*clsid, *iid, out);
}

static WINAPI HRESULT tt_infosoft_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static const GUID *const kList[] = { &CLSID_wb_Neutral_ };
    return dll_get_class_object_checked(kList, sizeof(kList) / sizeof(kList[0]), clsid, iid, out);
}

TT_EXPORTS("scrrun", scrrun_com486,
    { "DllGetClassObject",   (void *)tt_scrrun_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p2ws_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ws_DllUnregisterServer })

TT_EXPORTS("wshom.ocx", wshom_com486,
    { "DllCanUnloadNow",     (void *)tt_p2ws_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_wshom_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p2ws_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ws_DllUnregisterServer })

TT_EXPORTS("vbscript", vbscript_com486,
    { "DllCanUnloadNow",     (void *)tt_p2ws_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_vbscript_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p2ws_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ws_DllUnregisterServer })

TT_EXPORTS("jscript", jscript_com486,
    { "DllCanUnloadNow",     (void *)tt_p2ws_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_jscript_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p2ws_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ws_DllUnregisterServer })

TT_EXPORTS("msscript.ocx", msscript_com486,
    { "DLLGetDocumentation", (void *)tt_msscript_DLLGetDocumentation },
    { "DllCanUnloadNow",     (void *)tt_p2ws_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_msscript_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p2ws_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ws_DllUnregisterServer })

TT_EXPORTS("itss", itss_com486,
    { "DllCanUnloadNow",     (void *)tt_p2ws_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_itss_DllGetClassObject },
    { "DllInstall",          (void *)tt_p2ws_DllInstall },
    { "DllMain",             (void *)tt_p2ws_DllMain },
    { "DllRegisterServer",   (void *)tt_p2ws_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ws_DllUnregisterServer })

TT_EXPORTS("hhctrl.ocx", hhctrl_com486,
    { "DllGetClassObject",   (void *)tt_hhctrl_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p2ws_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ws_DllUnregisterServer })

TT_EXPORTS("scrobj", scrobj_com486,
    { "DllCanUnloadNow",     (void *)tt_p2ws_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_scrobj_DllGetClassObject },
    { "DllInstall",          (void *)tt_scrobj_DllInstall },
    { "DllRegisterServer",   (void *)tt_p2ws_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ws_DllUnregisterServer })

TT_EXPORTS("infosoft", infosoft_com486,
    { "DllCanUnloadNow",     (void *)tt_p2ws_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_infosoft_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_p2ws_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_p2ws_DllUnregisterServer })
