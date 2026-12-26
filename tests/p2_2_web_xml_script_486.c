/*
 * Topic 486 unit test: all 59 P2-2 launcher web / XML / scripting COM classes across 11 DLLs:
 *   scrrun (10), wshom.ocx (5), vbscript (7), jscript (3), msscript.ocx (6),
 *   msxml3 (13), msxml6 (6), itss (4), hhctrl.ocx (3), scrobj (1), infosoft (1).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s\n", __LINE__, #cond); \
        fails++; \
    } \
} while (0)

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

/* Bogus IID for negative QI checks */
DEF_GUID(IID_Bogus_, 0xDEAD0001, 0xBEEF, 0x4860, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88);
DEF_GUID(IID_IObjectSafety_, 0xCB5BDC81, 0x93C1, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);

/* scrrun IIDs */
DEF_GUID(IID_IDictionary_,     0x42C642C1, 0x97E1, 0x11CF, 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F);
DEF_GUID(IID_IFileSystem3_,    0x2A0B9D10, 0x4B87, 0x11D3, 0xA9, 0x7A, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
DEF_GUID(IID_ITextStream_,     0x53BAD8C1, 0xE718, 0x11CF, 0x89, 0x3D, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28);
DEF_GUID(IID_IFolder_,         0xC7C3F5A2, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
DEF_GUID(IID_IFile_,           0xC7C3F5A4, 0x88A3, 0x11D0, 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0);
DEF_GUID(IID_IXMLParser_,      0xD242361E, 0x51A0, 0x11D2, 0x9C, 0xAF, 0x00, 0x60, 0xB0, 0xEC, 0x3D, 0x39);

/* wshom IIDs */
DEF_GUID(IID_IWshShell3_,      0x41904400, 0xBE18, 0x11D3, 0xA2, 0x8B, 0x00, 0x10, 0x4B, 0xD3, 0x50, 0x90);
DEF_GUID(IID_IWshNetwork2_,    0x24BE5A31, 0xEDFE, 0x11D2, 0xB9, 0x33, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
DEF_GUID(IID_IWshCollection_,  0xF935DC27, 0x1CF0, 0x11D0, 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B);
DEF_GUID(IID_IWshEnvironment_, 0xF935DC29, 0x1CF0, 0x11D0, 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B);
DEF_GUID(IID_IWshShortcut_,    0xF935DC23, 0x1CF0, 0x11D0, 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B);

/* vbscript / jscript / msscript IIDs */
DEF_GUID(IID_IRegExp_,         0x3F4DACA0, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
DEF_GUID(IID_IRegExp2_,        0x3F4DACB0, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
DEF_GUID(IID_IMatch2_,         0x3F4DACB1, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
DEF_GUID(IID_IMatchColl2_,     0x3F4DACB2, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
DEF_GUID(IID_ISubMatches_,     0x3F4DACB3, 0x160D, 0x11D2, 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);
DEF_GUID(IID_IActiveScript_,   0xBB1A2AE1, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
#ifdef _WIN64
DEF_GUID(IID_IActiveScriptParse_,      0xC7EF7658, 0xE1EE, 0x480E, 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17);
DEF_GUID(IID_IActiveScriptParseProc2_, 0xFE7C4271, 0x210C, 0x448D, 0x9F, 0x54, 0x76, 0xDA, 0xB7, 0x04, 0x7B, 0x28);
#else
DEF_GUID(IID_IActiveScriptParse_,      0xBB1A2AE2, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
DEF_GUID(IID_IActiveScriptParseProc2_, 0x71EE5B20, 0xFB04, 0x11D1, 0xB3, 0xA8, 0x00, 0xA0, 0xC9, 0x11, 0xE8, 0xB2);
#endif
DEF_GUID(IID_IScriptControl_,  0x0E59F1D3, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);

/* msxml / itss / scrobj / infosoft IIDs */
DEF_GUID(IID_ISAXAttributes_,      0xF078ABE1, 0x45D2, 0x4832, 0x91, 0xEA, 0x44, 0x66, 0xCE, 0x2F, 0x25, 0xC9);
DEF_GUID(IID_IMXAttributes_,       0xF10D27CC, 0x3EC0, 0x415C, 0x8E, 0xD8, 0x77, 0xAB, 0x1C, 0x5E, 0x72, 0x62);
DEF_GUID(IID_ISAXContentHandler_,  0x1545CDFA, 0x9E4E, 0x4497, 0xA8, 0xA4, 0x2B, 0xF7, 0xD0, 0x11, 0x2C, 0x44);
DEF_GUID(IID_ISAXXMLReader_,       0xA4F96ED0, 0xF829, 0x476E, 0x81, 0xC0, 0xCD, 0xC7, 0xBD, 0x2A, 0x08, 0x02);
DEF_GUID(IID_IMXWriter_,           0x4D7FF4BA, 0x1565, 0x4EA8, 0x94, 0xE1, 0x6E, 0x72, 0x4A, 0x46, 0xF9, 0x8D);
DEF_GUID(IID_IMXNamespaceManager_, 0xC90352F6, 0x643C, 0x4FBC, 0xBB, 0x23, 0xE9, 0x96, 0xEB, 0x2D, 0x51, 0xFD);
DEF_GUID(IID_IVBMXNamespaceMgr_,   0xC90352F5, 0x643C, 0x4FBC, 0xBB, 0x23, 0xE9, 0x96, 0xEB, 0x2D, 0x51, 0xFD);
DEF_GUID(IID_IXMLHTTPRequest2_,    0xE5D37DC0, 0x552A, 0x4D52, 0x9C, 0xC0, 0xA1, 0x4D, 0x54, 0x6F, 0xBD, 0x04);
DEF_GUID(IID_IInternetProtocol_,   0x79EAC9E4, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
DEF_GUID(IID_IInternetProtInfo_,   0x79EAC9EC, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
DEF_GUID(IID_IGenScriptletTLib_,   0x2DE0A190, 0xA1A4, 0x11D1, 0xB3, 0x82, 0x00, 0xA0, 0xC9, 0x11, 0xE8, 0xB2);
DEF_GUID(IID_IWordBreaker_,        0xD53552C8, 0x77E3, 0x101A, 0xB5, 0x52, 0x08, 0x00, 0x2B, 0x33, 0xB0, 0xE6);

/* All 59 CLSIDs */
typedef struct { const char *name; const char *dll; GUID clsid; } ClassEntry;
static const ClassEntry kAll59[] = {
    /* scrrun (10) */
    { "Dictionary",             "scrrun.dll",   { 0xEE09B103, 0x97E0, 0x11CF, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } } },
    { "Drive",                  "scrrun.dll",   { 0xC7C3F5B1, 0x88A3, 0x11D0, { 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } } },
    { "Drives",                 "scrrun.dll",   { 0xC7C3F5B2, 0x88A3, 0x11D0, { 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } } },
    { "Encoder",                "scrrun.dll",   { 0x32DA2B15, 0xCFED, 0x11D1, { 0xB7, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0xB0, 0x85 } } },
    { "File",                   "scrrun.dll",   { 0xC7C3F5B5, 0x88A3, 0x11D0, { 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } } },
    { "FileSystemObject",       "scrrun.dll",   { 0x0D43FE01, 0xF093, 0x11CF, { 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28 } } },
    { "Files",                  "scrrun.dll",   { 0xC7C3F5B6, 0x88A3, 0x11D0, { 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } } },
    { "Folder",                 "scrrun.dll",   { 0xC7C3F5B3, 0x88A3, 0x11D0, { 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } } },
    { "Folders",                "scrrun.dll",   { 0xC7C3F5B4, 0x88A3, 0x11D0, { 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } } },
    { "TextStream",             "scrrun.dll",   { 0x0BB02EC0, 0xEF49, 0x11CF, { 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28 } } },
    /* wshom.ocx (5) */
    { "IWshNetwork_Class",      "wshom.ocx",    { 0xF935DC26, 0x1CF0, 0x11D0, { 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B } } },
    { "IWshShell_Class",        "wshom.ocx",    { 0xF935DC22, 0x1CF0, 0x11D0, { 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B } } },
    { "WshExec",                "wshom.ocx",    { 0x08FED191, 0xBE19, 0x11D3, { 0xA2, 0x8B, 0x00, 0x10, 0x4B, 0xD3, 0x50, 0x90 } } },
    { "WshNetwork",             "wshom.ocx",    { 0x093FF999, 0x1EA0, 0x4079, { 0x95, 0x25, 0x96, 0x14, 0xC3, 0x50, 0x4B, 0x74 } } },
    { "WshShell",               "wshom.ocx",    { 0x72C24DD5, 0xD70A, 0x438B, { 0x8A, 0x42, 0x98, 0x42, 0x4B, 0x88, 0xAF, 0xB8 } } },
    /* vbscript (7) */
    { "Match",                  "vbscript.dll", { 0x3F4DACA5, 0x160D, 0x11D2, { 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } } },
    { "MatchCollection",        "vbscript.dll", { 0x3F4DACA6, 0x160D, 0x11D2, { 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } } },
    { "SubMatches",             "vbscript.dll", { 0x3F4DACC0, 0x160D, 0x11D2, { 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } } },
    { "VBScript",               "vbscript.dll", { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } } },
    { "VBScriptAuthor",         "vbscript.dll", { 0xB54F3742, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } } },
    { "VBScriptEncode",         "vbscript.dll", { 0xB54F3743, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } } },
    { "VBScriptRegExp",         "vbscript.dll", { 0x3F4DACA4, 0x160D, 0x11D2, { 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } } },
    /* jscript (3) */
    { "JScript",                "jscript.dll",  { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } } },
    { "JScriptAuthor",          "jscript.dll",  { 0xF414C261, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } } },
    { "JScriptEncode",          "jscript.dll",  { 0xF414C262, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } } },
    /* msscript.ocx (6) */
    { "Error",                  "msscript.ocx", { 0x0E59F1DE, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } } },
    { "Module",                 "msscript.ocx", { 0x0E59F1DC, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } } },
    { "Modules",                "msscript.ocx", { 0x0E59F1DD, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } } },
    { "Procedure",              "msscript.ocx", { 0x0E59F1DA, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } } },
    { "Procedures",             "msscript.ocx", { 0x0E59F1DB, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } } },
    { "ScriptControl",          "msscript.ocx", { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } } },
    /* msxml3 (13) */
    { "MXHTMLWriter",           "msxml3.dll",   { 0xA4C23EC3, 0x6B70, 0x4466, { 0x91, 0x27, 0x55, 0x00, 0x77, 0x23, 0x99, 0x78 } } },
    { "MXHTMLWriter30",         "msxml3.dll",   { 0x853D1540, 0xC1A7, 0x4AA9, { 0xA2, 0x26, 0x4D, 0x3B, 0xD3, 0x01, 0x14, 0x6D } } },
    { "MXNamespaceManager",     "msxml3.dll",   { 0x88D969D5, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } } },
    { "MXXMLWriter",            "msxml3.dll",   { 0xFC220AD8, 0xA72A, 0x4EE8, { 0x92, 0x6E, 0x0B, 0x7A, 0xD1, 0x52, 0xA0, 0x20 } } },
    { "MXXMLWriter30",          "msxml3.dll",   { 0x3D813DFE, 0x6C91, 0x4A4E, { 0x8F, 0x41, 0x04, 0x34, 0x6A, 0x84, 0x1D, 0x9C } } },
    { "SAXAttributes",          "msxml3.dll",   { 0x4DD441AD, 0x526D, 0x4A77, { 0x9F, 0x1B, 0x98, 0x41, 0xED, 0x80, 0x2F, 0xB0 } } },
    { "SAXAttributes30",        "msxml3.dll",   { 0x3E784A01, 0xF3AE, 0x4DC0, { 0x93, 0x54, 0x95, 0x26, 0xB9, 0x37, 0x0E, 0xBA } } },
    { "SAXXMLReader",           "msxml3.dll",   { 0x079AA557, 0x4A18, 0x424A, { 0x8E, 0xEE, 0xE3, 0x9F, 0x0A, 0x8D, 0x41, 0xB9 } } },
    { "SAXXMLReader30",         "msxml3.dll",   { 0x3124C396, 0xFB13, 0x4836, { 0xA6, 0xAD, 0x13, 0x17, 0xF1, 0x71, 0x36, 0x88 } } },
    { "XMLParser",              "msxml3.dll",   { 0xF5078F19, 0xC551, 0x11D3, { 0x89, 0xB9, 0x00, 0x00, 0xF8, 0x1F, 0xE2, 0x21 } } },
    { "XMLParser26",            "msxml3.dll",   { 0xF5078F20, 0xC551, 0x11D3, { 0x89, 0xB9, 0x00, 0x00, 0xF8, 0x1F, 0xE2, 0x21 } } },
    { "XMLParser30",            "msxml3.dll",   { 0xF5078F31, 0xC551, 0x11D3, { 0x89, 0xB9, 0x00, 0x00, 0xF8, 0x1F, 0xE2, 0x21 } } },
    { "XMLView",                "msxml3.dll",   { 0x48123BC4, 0x99D9, 0x11D1, { 0xA6, 0xB3, 0x00, 0xC0, 0x4F, 0xD9, 0x15, 0x55 } } },
    /* msxml6 (6) */
    { "FreeThreadedXMLHTTP60",  "msxml6.dll",   { 0x88D96A09, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } } },
    { "MXHTMLWriter60",         "msxml6.dll",   { 0x88D96A10, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } } },
    { "MXNamespaceManager60",   "msxml6.dll",   { 0x88D96A11, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } } },
    { "MXXMLWriter60",          "msxml6.dll",   { 0x88D96A0F, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } } },
    { "SAXAttributes60",        "msxml6.dll",   { 0x88D96A0E, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } } },
    { "SAXXMLReader60",         "msxml6.dll",   { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } } },
    /* itss (4) */
    { "ITSProtocol",            "itss.dll",     { 0x9D148291, 0xB9C8, 0x11D0, { 0xA4, 0xCC, 0x00, 0x00, 0xF8, 0x01, 0x49, 0xF6 } } },
    { "ITStorage",              "itss.dll",     { 0x5D02926A, 0x212E, 0x11D0, { 0x9D, 0xF9, 0x00, 0xA0, 0xC9, 0x22, 0xE6, 0xEC } } },
    { "MSFSStore",              "itss.dll",     { 0xD54EEE56, 0xAAAB, 0x11D0, { 0x9E, 0x1D, 0x00, 0xA0, 0xC9, 0x22, 0xE6, 0xEC } } },
    { "MSITStore",              "itss.dll",     { 0x9D148290, 0xB9C8, 0x11D0, { 0xA4, 0xCC, 0x00, 0x00, 0xF8, 0x01, 0x49, 0xF6 } } },
    /* hhctrl.ocx (3) */
    { "HHCtrl",                 "hhctrl.ocx",   { 0x52A2AAAE, 0x085D, 0x4187, { 0x97, 0xEA, 0x8C, 0x30, 0xDB, 0x99, 0x04, 0x36 } } },
    { "OldHHCtrl1",             "hhctrl.ocx",   { 0xADB880A6, 0xD8FF, 0x11CF, { 0x93, 0x77, 0x00, 0xAA, 0x00, 0x3B, 0x7A, 0x11 } } },
    { "OldHHCtrl2",             "hhctrl.ocx",   { 0x41B23C28, 0x488E, 0x4E5C, { 0xAC, 0xE2, 0xBB, 0x0B, 0xBA, 0xBE, 0x99, 0xE8 } } },
    /* scrobj (1) */
    { "TypeLib",                "scrobj.dll",   { 0x06290BD5, 0x48AA, 0x11D2, { 0x84, 0x32, 0x00, 0x60, 0x08, 0xC3, 0xFB, 0xFC } } },
    /* infosoft (1) */
    { "wb_Neutral",             "infosoft.dll", { 0x369647E0, 0x17B0, 0x11CE, { 0x99, 0x50, 0x00, 0xAA, 0x00, 0x4B, 0xBB, 0x1F } } },
};

/* ================================================================== C COM vtable defs */

typedef struct IDictionary_c IDictionary_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDictionary_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDictionary_c *);
    ULONG   (WINAPI *Release)(IDictionary_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDictionary_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDictionary_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IDictionary_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDictionary_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *putref_Item)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *put_Item)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Item)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Add)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Count)(IDictionary_c *, LONG *);
    HRESULT (WINAPI *Exists)(IDictionary_c *, VARIANT *, VARIANT_BOOL *);
    HRESULT (WINAPI *Items)(IDictionary_c *, VARIANT *);
    HRESULT (WINAPI *put_Key)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Keys)(IDictionary_c *, VARIANT *);
    HRESULT (WINAPI *Remove)(IDictionary_c *, VARIANT *);
    HRESULT (WINAPI *RemoveAll)(IDictionary_c *);
    HRESULT (WINAPI *put_CompareMode)(IDictionary_c *, LONG);
    HRESULT (WINAPI *get_CompareMode)(IDictionary_c *, LONG *);
    HRESULT (WINAPI *_NewEnum)(IDictionary_c *, IUnknown **);
    HRESULT (WINAPI *get_HashVal)(IDictionary_c *, VARIANT *, VARIANT *);
} IDictionaryVtbl_c;
struct IDictionary_c { const IDictionaryVtbl_c *lpVtbl; };

typedef struct ITextStream_c ITextStream_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITextStream_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITextStream_c *);
    ULONG   (WINAPI *Release)(ITextStream_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITextStream_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITextStream_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(ITextStream_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITextStream_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Line)(ITextStream_c *, LONG *);
    HRESULT (WINAPI *get_Column)(ITextStream_c *, LONG *);
    HRESULT (WINAPI *get_AtEndOfStream)(ITextStream_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_AtEndOfLine)(ITextStream_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *Read)(ITextStream_c *, LONG, BSTR *);
    HRESULT (WINAPI *ReadLine)(ITextStream_c *, BSTR *);
    HRESULT (WINAPI *ReadAll)(ITextStream_c *, BSTR *);
    HRESULT (WINAPI *Write)(ITextStream_c *, BSTR);
    HRESULT (WINAPI *WriteLine)(ITextStream_c *, BSTR);
    HRESULT (WINAPI *WriteBlankLines)(ITextStream_c *, LONG);
    HRESULT (WINAPI *Skip)(ITextStream_c *, LONG);
    HRESULT (WINAPI *SkipLine)(ITextStream_c *);
    HRESULT (WINAPI *Close)(ITextStream_c *);
} ITextStreamVtbl_c;
struct ITextStream_c { const ITextStreamVtbl_c *lpVtbl; };

typedef struct IFolder_c IFolder_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFolder_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFolder_c *);
    ULONG   (WINAPI *Release)(IFolder_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IFolder_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IFolder_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IFolder_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IFolder_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Path)(IFolder_c *, BSTR *);
    HRESULT (WINAPI *get_Name)(IFolder_c *, BSTR *);
    HRESULT (WINAPI *put_Name)(IFolder_c *, BSTR);
} IFolderVtbl_c;
struct IFolder_c { const IFolderVtbl_c *lpVtbl; };

typedef struct IFile_c IFile_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFile_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFile_c *);
    ULONG   (WINAPI *Release)(IFile_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IFile_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IFile_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IFile_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IFile_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Path)(IFile_c *, BSTR *);
    HRESULT (WINAPI *get_Name)(IFile_c *, BSTR *);
    HRESULT (WINAPI *put_Name)(IFile_c *, BSTR);
} IFileVtbl_c;
struct IFile_c { const IFileVtbl_c *lpVtbl; };

typedef struct IXMLParser_c IXMLParser_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLParser_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLParser_c *);
    ULONG   (WINAPI *Release)(IXMLParser_c *);
    HRESULT (WINAPI *SetFactory)(IXMLParser_c *, IUnknown *);
    HRESULT (WINAPI *GetFactory)(IXMLParser_c *, IUnknown **);
    HRESULT (WINAPI *Abort)(IXMLParser_c *, BSTR);
    ULONG   (WINAPI *GetLineNumber)(IXMLParser_c *);
    ULONG   (WINAPI *GetLinePosition)(IXMLParser_c *);
    ULONG   (WINAPI *GetAbsolutePosition)(IXMLParser_c *);
    HRESULT (WINAPI *GetLineBuffer)(IXMLParser_c *, const WCHAR **, ULONG *, ULONG *);
    HRESULT (WINAPI *GetLastError)(IXMLParser_c *);
    HRESULT (WINAPI *GetErrorInfo)(IXMLParser_c *, BSTR *);
    ULONG   (WINAPI *GetFlags)(IXMLParser_c *);
    HRESULT (WINAPI *GetURL)(IXMLParser_c *, const WCHAR **);
    HRESULT (WINAPI *SetURL)(IXMLParser_c *, const WCHAR *, const WCHAR *, BOOL);
    HRESULT (WINAPI *Load)(IXMLParser_c *, BOOL, IUnknown *, IUnknown *, DWORD);
    HRESULT (WINAPI *SetInput)(IXMLParser_c *, IUnknown *);
    HRESULT (WINAPI *PushData)(IXMLParser_c *, const char *, ULONG, BOOL);
} IXMLParserVtbl_c;
struct IXMLParser_c { const IXMLParserVtbl_c *lpVtbl; };

typedef struct IFileSystem3_c IFileSystem3_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFileSystem3_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFileSystem3_c *);
    ULONG   (WINAPI *Release)(IFileSystem3_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IFileSystem3_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IFileSystem3_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IFileSystem3_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IFileSystem3_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Drives)(IFileSystem3_c *, void **);
    HRESULT (WINAPI *BuildPath)(IFileSystem3_c *, BSTR, BSTR, BSTR *);
    HRESULT (WINAPI *GetDriveName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetParentFolderName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetFileName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetBaseName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetExtensionName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetAbsolutePathName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetTempName)(IFileSystem3_c *, BSTR *);
    HRESULT (WINAPI *DriveExists)(IFileSystem3_c *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *FileExists)(IFileSystem3_c *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *FolderExists)(IFileSystem3_c *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *GetDrive)(IFileSystem3_c *, BSTR, void **);
    HRESULT (WINAPI *GetFile)(IFileSystem3_c *, BSTR, void **);
    HRESULT (WINAPI *GetFolder)(IFileSystem3_c *, BSTR, IFolder_c **);
    HRESULT (WINAPI *GetSpecialFolder)(IFileSystem3_c *, LONG, IFolder_c **);
    HRESULT (WINAPI *DeleteFile)(IFileSystem3_c *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *DeleteFolder)(IFileSystem3_c *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *MoveFile)(IFileSystem3_c *, BSTR, BSTR);
    HRESULT (WINAPI *MoveFolder)(IFileSystem3_c *, BSTR, BSTR);
    HRESULT (WINAPI *CopyFile)(IFileSystem3_c *, BSTR, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *CopyFolder)(IFileSystem3_c *, BSTR, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *CreateFolder)(IFileSystem3_c *, BSTR, IFolder_c **);
    HRESULT (WINAPI *CreateTextFile)(IFileSystem3_c *, BSTR, VARIANT_BOOL, VARIANT_BOOL, ITextStream_c **);
    HRESULT (WINAPI *OpenTextFile)(IFileSystem3_c *, BSTR, LONG, VARIANT_BOOL, LONG, ITextStream_c **);
    HRESULT (WINAPI *GetStandardStream)(IFileSystem3_c *, LONG, VARIANT_BOOL, ITextStream_c **);
    HRESULT (WINAPI *GetFileVersion)(IFileSystem3_c *, BSTR, BSTR *);
} IFileSystem3Vtbl_c;
struct IFileSystem3_c { const IFileSystem3Vtbl_c *lpVtbl; };

typedef struct IWshCollection_c IWshCollection_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWshCollection_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshCollection_c *);
    ULONG   (WINAPI *Release)(IWshCollection_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshCollection_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshCollection_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshCollection_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshCollection_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Item)(IWshCollection_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Count)(IWshCollection_c *, LONG *);
    HRESULT (WINAPI *get_length)(IWshCollection_c *, LONG *);
    HRESULT (WINAPI *_NewEnum)(IWshCollection_c *, IUnknown **);
} IWshCollectionVtbl_c;
struct IWshCollection_c { const IWshCollectionVtbl_c *lpVtbl; };

typedef struct IWshEnvironment_c IWshEnvironment_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWshEnvironment_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshEnvironment_c *);
    ULONG   (WINAPI *Release)(IWshEnvironment_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshEnvironment_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshEnvironment_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshEnvironment_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshEnvironment_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Item)(IWshEnvironment_c *, BSTR, BSTR *);
    HRESULT (WINAPI *put_Item)(IWshEnvironment_c *, BSTR, BSTR);
    HRESULT (WINAPI *Count)(IWshEnvironment_c *, LONG *);
    HRESULT (WINAPI *get_length)(IWshEnvironment_c *, LONG *);
    HRESULT (WINAPI *_NewEnum)(IWshEnvironment_c *, IUnknown **);
    HRESULT (WINAPI *Remove)(IWshEnvironment_c *, BSTR);
} IWshEnvironmentVtbl_c;
struct IWshEnvironment_c { const IWshEnvironmentVtbl_c *lpVtbl; };

typedef struct IWshShortcut_c IWshShortcut_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWshShortcut_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshShortcut_c *);
    ULONG   (WINAPI *Release)(IWshShortcut_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshShortcut_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshShortcut_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshShortcut_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshShortcut_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_FullName)(IWshShortcut_c *, BSTR *);
    HRESULT (WINAPI *get_Arguments)(IWshShortcut_c *, BSTR *);
    HRESULT (WINAPI *put_Arguments)(IWshShortcut_c *, BSTR);
    HRESULT (WINAPI *get_Description)(IWshShortcut_c *, BSTR *);
    HRESULT (WINAPI *put_Description)(IWshShortcut_c *, BSTR);
    HRESULT (WINAPI *get_Hotkey)(IWshShortcut_c *, BSTR *);
    HRESULT (WINAPI *put_Hotkey)(IWshShortcut_c *, BSTR);
    HRESULT (WINAPI *get_IconLocation)(IWshShortcut_c *, BSTR *);
    HRESULT (WINAPI *put_IconLocation)(IWshShortcut_c *, BSTR);
    HRESULT (WINAPI *put_RelativePath)(IWshShortcut_c *, BSTR);
    HRESULT (WINAPI *get_TargetPath)(IWshShortcut_c *, BSTR *);
    HRESULT (WINAPI *put_TargetPath)(IWshShortcut_c *, BSTR);
    HRESULT (WINAPI *get_WindowStyle)(IWshShortcut_c *, int *);
    HRESULT (WINAPI *put_WindowStyle)(IWshShortcut_c *, int);
    HRESULT (WINAPI *get_WorkingDirectory)(IWshShortcut_c *, BSTR *);
    HRESULT (WINAPI *put_WorkingDirectory)(IWshShortcut_c *, BSTR);
    HRESULT (WINAPI *Load)(IWshShortcut_c *, BSTR);
    HRESULT (WINAPI *Save)(IWshShortcut_c *);
} IWshShortcutVtbl_c;
struct IWshShortcut_c { const IWshShortcutVtbl_c *lpVtbl; };

typedef struct IWshShell3_c IWshShell3_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWshShell3_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshShell3_c *);
    ULONG   (WINAPI *Release)(IWshShell3_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshShell3_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshShell3_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshShell3_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshShell3_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_SpecialFolders)(IWshShell3_c *, IWshCollection_c **);
    HRESULT (WINAPI *get_Environment)(IWshShell3_c *, VARIANT *, IWshEnvironment_c **);
    HRESULT (WINAPI *Run)(IWshShell3_c *, BSTR, VARIANT *, VARIANT *, int *);
    HRESULT (WINAPI *Popup)(IWshShell3_c *, BSTR, VARIANT *, VARIANT *, VARIANT *, int *);
    HRESULT (WINAPI *CreateShortcut)(IWshShell3_c *, BSTR, IDispatch **);
    HRESULT (WINAPI *ExpandEnvironmentStrings)(IWshShell3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *RegRead)(IWshShell3_c *, BSTR, VARIANT *);
    HRESULT (WINAPI *RegWrite)(IWshShell3_c *, BSTR, VARIANT *, VARIANT *);
    HRESULT (WINAPI *RegDelete)(IWshShell3_c *, BSTR);
    HRESULT (WINAPI *LogEvent)(IWshShell3_c *, VARIANT *, BSTR, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *AppActivate)(IWshShell3_c *, VARIANT *, VARIANT *, VARIANT_BOOL *);
    HRESULT (WINAPI *SendKeys)(IWshShell3_c *, BSTR, VARIANT *);
    HRESULT (WINAPI *Exec)(IWshShell3_c *, BSTR, void **);
    HRESULT (WINAPI *get_CurrentDirectory)(IWshShell3_c *, BSTR *);
    HRESULT (WINAPI *put_CurrentDirectory)(IWshShell3_c *, BSTR);
} IWshShell3Vtbl_c;
struct IWshShell3_c { const IWshShell3Vtbl_c *lpVtbl; };

typedef struct IWshNetwork2_c IWshNetwork2_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWshNetwork2_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshNetwork2_c *);
    ULONG   (WINAPI *Release)(IWshNetwork2_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshNetwork2_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshNetwork2_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshNetwork2_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshNetwork2_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_UserDomain)(IWshNetwork2_c *, BSTR *);
    HRESULT (WINAPI *get_UserName)(IWshNetwork2_c *, BSTR *);
    HRESULT (WINAPI *get_UserProfile)(IWshNetwork2_c *, BSTR *);
    HRESULT (WINAPI *get_ComputerName)(IWshNetwork2_c *, BSTR *);
} IWshNetwork2Vtbl_c;
struct IWshNetwork2_c { const IWshNetwork2Vtbl_c *lpVtbl; };

typedef struct IRegExp2_c IRegExp2_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRegExp2_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRegExp2_c *);
    ULONG   (WINAPI *Release)(IRegExp2_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IRegExp2_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IRegExp2_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IRegExp2_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IRegExp2_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Pattern)(IRegExp2_c *, BSTR *);
    HRESULT (WINAPI *put_Pattern)(IRegExp2_c *, BSTR);
    HRESULT (WINAPI *get_IgnoreCase)(IRegExp2_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_IgnoreCase)(IRegExp2_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Global)(IRegExp2_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_Global)(IRegExp2_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Multiline)(IRegExp2_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_Multiline)(IRegExp2_c *, VARIANT_BOOL);
    HRESULT (WINAPI *Execute)(IRegExp2_c *, BSTR, IDispatch **);
    HRESULT (WINAPI *Test)(IRegExp2_c *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *Replace)(IRegExp2_c *, BSTR, VARIANT, BSTR *);
} IRegExp2Vtbl_c;
struct IRegExp2_c { const IRegExp2Vtbl_c *lpVtbl; };

typedef struct IMatchColl2_c IMatchColl2_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMatchColl2_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMatchColl2_c *);
    ULONG   (WINAPI *Release)(IMatchColl2_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMatchColl2_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMatchColl2_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IMatchColl2_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMatchColl2_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Item)(IMatchColl2_c *, LONG, IDispatch **);
    HRESULT (WINAPI *get_Count)(IMatchColl2_c *, LONG *);
    HRESULT (WINAPI *get__NewEnum)(IMatchColl2_c *, IUnknown **);
} IMatchColl2Vtbl_c;
struct IMatchColl2_c { const IMatchColl2Vtbl_c *lpVtbl; };

typedef struct IMatch2_c IMatch2_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMatch2_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMatch2_c *);
    ULONG   (WINAPI *Release)(IMatch2_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMatch2_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMatch2_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IMatch2_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMatch2_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Value)(IMatch2_c *, BSTR *);
    HRESULT (WINAPI *get_FirstIndex)(IMatch2_c *, LONG *);
    HRESULT (WINAPI *get_Length)(IMatch2_c *, LONG *);
    HRESULT (WINAPI *get_SubMatches)(IMatch2_c *, IDispatch **);
} IMatch2Vtbl_c;
struct IMatch2_c { const IMatch2Vtbl_c *lpVtbl; };

typedef struct ISubMatches_c ISubMatches_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISubMatches_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISubMatches_c *);
    ULONG   (WINAPI *Release)(ISubMatches_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISubMatches_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISubMatches_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(ISubMatches_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISubMatches_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Item)(ISubMatches_c *, LONG, VARIANT *);
    HRESULT (WINAPI *get_Count)(ISubMatches_c *, LONG *);
    HRESULT (WINAPI *get__NewEnum)(ISubMatches_c *, IUnknown **);
} ISubMatchesVtbl_c;
struct ISubMatches_c { const ISubMatchesVtbl_c *lpVtbl; };

typedef struct IActiveScript_c IActiveScript_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScript_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScript_c *);
    ULONG   (WINAPI *Release)(IActiveScript_c *);
    HRESULT (WINAPI *SetScriptSite)(IActiveScript_c *, void *);
    HRESULT (WINAPI *GetScriptSite)(IActiveScript_c *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(IActiveScript_c *, LONG);
    HRESULT (WINAPI *GetScriptState)(IActiveScript_c *, LONG *);
    HRESULT (WINAPI *Close)(IActiveScript_c *);
    HRESULT (WINAPI *AddNamedItem)(IActiveScript_c *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(IActiveScript_c *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(IActiveScript_c *, LPCOLESTR, IDispatch **);
} IActiveScriptVtbl_c;
struct IActiveScript_c { const IActiveScriptVtbl_c *lpVtbl; };

typedef struct IActiveScriptParse_c IActiveScriptParse_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptParse_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptParse_c *);
    ULONG   (WINAPI *Release)(IActiveScriptParse_c *);
    HRESULT (WINAPI *InitNew)(IActiveScriptParse_c *);
    HRESULT (WINAPI *AddScriptlet)(IActiveScriptParse_c *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(IActiveScriptParse_c *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParseVtbl_c;
struct IActiveScriptParse_c { const IActiveScriptParseVtbl_c *lpVtbl; };

typedef struct IObjectSafety_c IObjectSafety_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IObjectSafety_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IObjectSafety_c *);
    ULONG   (WINAPI *Release)(IObjectSafety_c *);
    HRESULT (WINAPI *GetInterfaceSafetyOptions)(IObjectSafety_c *, REFIID, DWORD *, DWORD *);
    HRESULT (WINAPI *SetInterfaceSafetyOptions)(IObjectSafety_c *, REFIID, DWORD, DWORD);
} IObjectSafetyVtbl_c;
struct IObjectSafety_c { const IObjectSafetyVtbl_c *lpVtbl; };

typedef struct IScriptControl_c IScriptControl_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptControl_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptControl_c *);
    ULONG   (WINAPI *Release)(IScriptControl_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptControl_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptControl_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptControl_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptControl_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Language)(IScriptControl_c *, BSTR *);
    HRESULT (WINAPI *put_Language)(IScriptControl_c *, BSTR);
    HRESULT (WINAPI *get_State)(IScriptControl_c *, LONG *);
    HRESULT (WINAPI *put_State)(IScriptControl_c *, LONG);
    HRESULT (WINAPI *put_SitehWnd)(IScriptControl_c *, LONG);
    HRESULT (WINAPI *get_SitehWnd)(IScriptControl_c *, LONG *);
    HRESULT (WINAPI *get_Timeout)(IScriptControl_c *, LONG *);
    HRESULT (WINAPI *put_Timeout)(IScriptControl_c *, LONG);
    HRESULT (WINAPI *get_AllowUI)(IScriptControl_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_AllowUI)(IScriptControl_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_UseSafeSubset)(IScriptControl_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_UseSafeSubset)(IScriptControl_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Modules)(IScriptControl_c *, void **);
    HRESULT (WINAPI *get_Error)(IScriptControl_c *, void **);
    HRESULT (WINAPI *get_CodeObject)(IScriptControl_c *, IDispatch **);
    HRESULT (WINAPI *get_Procedures)(IScriptControl_c *, void **);
    HRESULT (WINAPI *_AboutBox)(IScriptControl_c *);
    HRESULT (WINAPI *AddObject)(IScriptControl_c *, BSTR, IDispatch *, VARIANT_BOOL);
    HRESULT (WINAPI *Reset)(IScriptControl_c *);
    HRESULT (WINAPI *AddCode)(IScriptControl_c *, BSTR);
    HRESULT (WINAPI *Eval)(IScriptControl_c *, BSTR, VARIANT *);
    HRESULT (WINAPI *ExecuteStatement)(IScriptControl_c *, BSTR);
    HRESULT (WINAPI *Run)(IScriptControl_c *, BSTR, SAFEARRAY **, VARIANT *);
} IScriptControlVtbl_c;
struct IScriptControl_c { const IScriptControlVtbl_c *lpVtbl; };

typedef struct ISAXAttributes_c ISAXAttributes_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISAXAttributes_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXAttributes_c *);
    ULONG   (WINAPI *Release)(ISAXAttributes_c *);
    HRESULT (WINAPI *getLength)(ISAXAttributes_c *, int *);
    HRESULT (WINAPI *getURI)(ISAXAttributes_c *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getLocalName)(ISAXAttributes_c *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getQName)(ISAXAttributes_c *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getName)(ISAXAttributes_c *, int, const WCHAR **, int *, const WCHAR **, int *, const WCHAR **, int *);
    HRESULT (WINAPI *getIndexFromName)(ISAXAttributes_c *, const WCHAR *, int, const WCHAR *, int, int *);
    HRESULT (WINAPI *getIndexFromQName)(ISAXAttributes_c *, const WCHAR *, int, int *);
    HRESULT (WINAPI *getType)(ISAXAttributes_c *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getTypeFromName)(ISAXAttributes_c *, const WCHAR *, int, const WCHAR *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getTypeFromQName)(ISAXAttributes_c *, const WCHAR *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getValue)(ISAXAttributes_c *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getValueFromName)(ISAXAttributes_c *, const WCHAR *, int, const WCHAR *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getValueFromQName)(ISAXAttributes_c *, const WCHAR *, int, const WCHAR **, int *);
} ISAXAttributesVtbl_c;
struct ISAXAttributes_c { const ISAXAttributesVtbl_c *lpVtbl; };

typedef struct IMXAttributes_c IMXAttributes_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMXAttributes_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMXAttributes_c *);
    ULONG   (WINAPI *Release)(IMXAttributes_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMXAttributes_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMXAttributes_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IMXAttributes_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMXAttributes_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *addAttribute)(IMXAttributes_c *, BSTR, BSTR, BSTR, BSTR, BSTR);
    HRESULT (WINAPI *addAttributeFromIndex)(IMXAttributes_c *, VARIANT, int);
    HRESULT (WINAPI *clear)(IMXAttributes_c *);
    HRESULT (WINAPI *removeAttribute)(IMXAttributes_c *, int);
} IMXAttributesVtbl_c;
struct IMXAttributes_c { const IMXAttributesVtbl_c *lpVtbl; };

typedef struct ISAXXMLReader_c ISAXXMLReader_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISAXXMLReader_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXXMLReader_c *);
    ULONG   (WINAPI *Release)(ISAXXMLReader_c *);
    HRESULT (WINAPI *getFeature)(ISAXXMLReader_c *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(ISAXXMLReader_c *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(ISAXXMLReader_c *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(ISAXXMLReader_c *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putEntityResolver)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getContentHandler)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putContentHandler)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getDTDHandler)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putDTDHandler)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getErrorHandler)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putErrorHandler)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getBaseURL)(ISAXXMLReader_c *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(ISAXXMLReader_c *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(ISAXXMLReader_c *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(ISAXXMLReader_c *, const WCHAR *);
    HRESULT (WINAPI *parse)(ISAXXMLReader_c *, VARIANT);
    HRESULT (WINAPI *parseURL)(ISAXXMLReader_c *, const WCHAR *);
} ISAXXMLReaderVtbl_c;
struct ISAXXMLReader_c { const ISAXXMLReaderVtbl_c *lpVtbl; };

typedef struct IMXWriter_c IMXWriter_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMXWriter_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMXWriter_c *);
    ULONG   (WINAPI *Release)(IMXWriter_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMXWriter_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMXWriter_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IMXWriter_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMXWriter_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_output)(IMXWriter_c *, VARIANT);
    HRESULT (WINAPI *get_output)(IMXWriter_c *, VARIANT *);
    HRESULT (WINAPI *put_encoding)(IMXWriter_c *, BSTR);
    HRESULT (WINAPI *get_encoding)(IMXWriter_c *, BSTR *);
    HRESULT (WINAPI *put_byteOrderMark)(IMXWriter_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_byteOrderMark)(IMXWriter_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_indent)(IMXWriter_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_indent)(IMXWriter_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_standalone)(IMXWriter_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_standalone)(IMXWriter_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_omitXMLDeclaration)(IMXWriter_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_omitXMLDeclaration)(IMXWriter_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_version)(IMXWriter_c *, BSTR);
    HRESULT (WINAPI *get_version)(IMXWriter_c *, BSTR *);
    HRESULT (WINAPI *put_disableOutputEscaping)(IMXWriter_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_disableOutputEscaping)(IMXWriter_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *flush)(IMXWriter_c *);
} IMXWriterVtbl_c;
struct IMXWriter_c { const IMXWriterVtbl_c *lpVtbl; };

typedef struct IMXNamespaceManager_c IMXNamespaceManager_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMXNamespaceManager_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMXNamespaceManager_c *);
    ULONG   (WINAPI *Release)(IMXNamespaceManager_c *);
    HRESULT (WINAPI *putAllowOverride)(IMXNamespaceManager_c *, VARIANT_BOOL);
    HRESULT (WINAPI *getAllowOverride)(IMXNamespaceManager_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *reset)(IMXNamespaceManager_c *);
    HRESULT (WINAPI *pushContext)(IMXNamespaceManager_c *);
    HRESULT (WINAPI *pushNodeContext)(IMXNamespaceManager_c *, IUnknown *, VARIANT_BOOL);
    HRESULT (WINAPI *popContext)(IMXNamespaceManager_c *);
    HRESULT (WINAPI *declarePrefix)(IMXNamespaceManager_c *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *getDeclaredPrefix)(IMXNamespaceManager_c *, LONG, WCHAR *, int *);
    HRESULT (WINAPI *getPrefix)(IMXNamespaceManager_c *, const WCHAR *, LONG, WCHAR *, int *);
    HRESULT (WINAPI *getURI)(IMXNamespaceManager_c *, const WCHAR *, IUnknown *, WCHAR *, int *);
} IMXNamespaceManagerVtbl_c;
struct IMXNamespaceManager_c { const IMXNamespaceManagerVtbl_c *lpVtbl; };

typedef struct IXMLHTTPRequest2_c IXMLHTTPRequest2_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLHTTPRequest2_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLHTTPRequest2_c *);
    ULONG   (WINAPI *Release)(IXMLHTTPRequest2_c *);
    HRESULT (WINAPI *Open)(IXMLHTTPRequest2_c *, const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *Send)(IXMLHTTPRequest2_c *, IUnknown *, ULONGLONG);
    HRESULT (WINAPI *Abort)(IXMLHTTPRequest2_c *);
    HRESULT (WINAPI *SetCookie)(IXMLHTTPRequest2_c *, const void *, DWORD *);
    HRESULT (WINAPI *SetCustomResponseStream)(IXMLHTTPRequest2_c *, IUnknown *);
    HRESULT (WINAPI *SetProperty)(IXMLHTTPRequest2_c *, DWORD, ULONGLONG);
    HRESULT (WINAPI *SetRequestHeader)(IXMLHTTPRequest2_c *, const WCHAR *, const WCHAR *);
} IXMLHTTPRequest2Vtbl_c;
struct IXMLHTTPRequest2_c { const IXMLHTTPRequest2Vtbl_c *lpVtbl; };

/* IWordBreaker / IWordSink test helper */
typedef struct TEXT_SOURCE_c TEXT_SOURCE_c;
struct TEXT_SOURCE_c {
    HRESULT (WINAPI *pfnFillTextBuffer)(TEXT_SOURCE_c *);
    const WCHAR *awcBuffer;
    ULONG iEnd;
    ULONG iCur;
};
typedef struct TestWordSink TestWordSink;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestWordSink *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestWordSink *);
    ULONG   (WINAPI *Release)(TestWordSink *);
    HRESULT (WINAPI *PutWord)(TestWordSink *, ULONG, const WCHAR *, ULONG, ULONG);
    HRESULT (WINAPI *PutAltWord)(TestWordSink *, ULONG, const WCHAR *, ULONG, ULONG);
    HRESULT (WINAPI *StartAltPhrase)(TestWordSink *);
    HRESULT (WINAPI *EndAltPhrase)(TestWordSink *);
    HRESULT (WINAPI *PutBreak)(TestWordSink *, DWORD);
} IWordSinkVtbl_c;
struct TestWordSink {
    const IWordSinkVtbl_c *lpVtbl;
    int count;
    WCHAR words[8][32];
};
static HRESULT WINAPI ws_qi(TestWordSink *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG   WINAPI ws_ar(TestWordSink *s) { (void)s; return 1; }
static HRESULT WINAPI ws_put(TestWordSink *s, ULONG cwc, const WCHAR *buf, ULONG sl, ULONG sp)
{
    (void)sl; (void)sp;
    if (s->count < 8 && cwc < 31) {
        memcpy(s->words[s->count], buf, cwc * sizeof(WCHAR));
        s->words[s->count][cwc] = 0;
        s->count++;
    }
    return S_OK;
}
static HRESULT WINAPI ws_noop(TestWordSink *s) { (void)s; return S_OK; }
static HRESULT WINAPI ws_brk(TestWordSink *s, DWORD b) { (void)s; (void)b; return S_OK; }
static const IWordSinkVtbl_c g_ws_vtbl = { ws_qi, ws_ar, ws_ar, ws_put, ws_put, ws_noop, ws_noop, ws_brk };

typedef struct IWordBreaker_c IWordBreaker_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWordBreaker_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWordBreaker_c *);
    ULONG   (WINAPI *Release)(IWordBreaker_c *);
    HRESULT (WINAPI *Init)(IWordBreaker_c *, BOOL, ULONG, BOOL *);
    HRESULT (WINAPI *BreakText)(IWordBreaker_c *, TEXT_SOURCE_c *, TestWordSink *, IUnknown *);
} IWordBreakerVtbl_c;
struct IWordBreaker_c { const IWordBreakerVtbl_c *lpVtbl; };

/* ================================================================== Tests */

static void test_all_59_clsids_and_dlls(void)
{
    size_t n = sizeof(kAll59) / sizeof(kAll59[0]);
    CHECK(n == 59);
    for (size_t i = 0; i < n; i++) {
        IUnknown *unk = NULL;
        HRESULT hr = CoCreateInstance(&kAll59[i].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
#ifdef _WIN64
        /* Win11 26100 (sweep101 msscript / d1_dll:7): msscript.ocx is 32-bit WOW64-only */
        if (strcmp(kAll59[i].dll, "msscript.ocx") == 0) {
            CHECK(hr == REGDB_E_CLASSNOTREG && unk == NULL);
            continue;
        }
#endif
        if (hr != S_OK || !unk) {
            printf("FAIL CoCreateInstance(%s): hr=0x%08lx\n", kAll59[i].name, (unsigned long)hr);
            fails++;
            continue;
        }
        /* NULL ppv -> E_POINTER */
        CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, NULL) == E_POINTER);
        /* Unknown IID -> E_NOINTERFACE & *ppv = NULL */
        void *pv = (void *)(uintptr_t)0x1234;
        CHECK(IUnknown_QueryInterface(unk, &IID_Bogus_, &pv) == E_NOINTERFACE && pv == NULL);
        /* Identity check */
        IUnknown *unk2 = NULL;
        CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)&unk2) == S_OK && unk2 == unk);
        if (unk2) IUnknown_Release(unk2);
        IUnknown_Release(unk);
    }

    /* Per-DLL LoadLibrary + DllGetClassObject */
    typedef HRESULT (WINAPI *pfn_DGCO)(const GUID *, const GUID *, void **);
    static const char *const kDlls[11] = {
        "scrrun.dll", "wshom.ocx", "vbscript.dll", "jscript.dll", "msscript.ocx",
        "msxml3.dll", "msxml6.dll", "itss.dll", "hhctrl.ocx", "scrobj.dll", "infosoft.dll",
    };
    for (int d = 0; d < 11; d++) {
        HMODULE h = LoadLibraryA(kDlls[d]);
#ifdef _WIN64
        if (strcmp(kDlls[d], "msscript.ocx") == 0) {
            CHECK(h == NULL);
            continue;
        }
#endif
        CHECK(h != NULL);
        if (!h) continue;
        pfn_DGCO dgco = (pfn_DGCO)GetProcAddress(h, "DllGetClassObject");
        CHECK(dgco != NULL);
        if (dgco) {
            /* Find first CLSID belonging to this DLL */
            for (size_t i = 0; i < n; i++) {
                if (strcmp(kAll59[i].dll, kDlls[d]) == 0) {
                    IClassFactory *cf = NULL;
                    HRESULT hr = dgco(&kAll59[i].clsid, &IID_IClassFactory, (void **)&cf);
                    CHECK(hr == S_OK && cf != NULL);
                    if (cf) {
                        IUnknown *obj = NULL;
                        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&obj) == S_OK && obj != NULL);
                        if (obj) IUnknown_Release(obj);
                        IClassFactory_Release(cf);
                    }
                    void *bad = (void *)0x1;
                    HRESULT hr_bad = dgco(&IID_Bogus_, &IID_IClassFactory, &bad);
                    CHECK(FAILED(hr_bad) && bad == NULL);
                    HRESULT hr_null = dgco(&kAll59[i].clsid, &IID_IClassFactory, NULL);
                    if (strncmp(kDlls[d], "msxml", 5) == 0)
                        CHECK(hr_null == E_POINTER || hr_null == E_INVALIDARG);
                    else
                        CHECK(hr_null == E_POINTER);
                    break;
                }
            }
        }
        FreeLibrary(h);
    }

    /* ProgID resolution */
    CLSID clsid;
    CHECK(CLSIDFromProgID(L"Scripting.Dictionary", &clsid) == S_OK && IsEqualGUID(&clsid, &kAll59[0].clsid));
    CHECK(CLSIDFromProgID(L"Scripting.FileSystemObject", &clsid) == S_OK && IsEqualGUID(&clsid, &kAll59[5].clsid));
    CHECK(CLSIDFromProgID(L"WScript.Shell", &clsid) == S_OK && IsEqualGUID(&clsid, &kAll59[14].clsid));
    CHECK(CLSIDFromProgID(L"WScript.Network", &clsid) == S_OK && IsEqualGUID(&clsid, &kAll59[13].clsid));
    CHECK(CLSIDFromProgID(L"VBScript.RegExp", &clsid) == S_OK && IsEqualGUID(&clsid, &kAll59[21].clsid));
#ifdef _WIN64
    CHECK(CLSIDFromProgID(L"MSScriptControl.ScriptControl", &clsid) == CO_E_CLASSSTRING);
#else
    CHECK(CLSIDFromProgID(L"MSScriptControl.ScriptControl", &clsid) == S_OK && IsEqualGUID(&clsid, &kAll59[30].clsid));
#endif
    CHECK(CLSIDFromProgID(L"Msxml2.SAXXMLReader.6.0", &clsid) == S_OK && IsEqualGUID(&clsid, &kAll59[49].clsid));
}

static void test_dictionary(void)
{
    IDictionary_c *dict = NULL;
    CHECK(CoCreateInstance(&kAll59[0].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IDictionary_, (void **)&dict) == S_OK && dict != NULL);
    if (!dict) return;

    /* CompareMode: TextCompare (1) */
    CHECK(dict->lpVtbl->put_CompareMode(dict, 1) == S_OK);
    LONG cm = -1;
    CHECK(dict->lpVtbl->get_CompareMode(dict, &cm) == S_OK && cm == 1);

    VARIANT k1, v1, k1_upper;
    VariantInit(&k1); k1.vt = VT_BSTR; k1.bstrVal = SysAllocString(L"Alpha");
    VariantInit(&v1); v1.vt = VT_I4; v1.lVal = 42;
    VariantInit(&k1_upper); k1_upper.vt = VT_BSTR; k1_upper.bstrVal = SysAllocString(L"ALPHA");

    CHECK(dict->lpVtbl->Add(dict, &k1, &v1) == S_OK);
    /* Duplicate Add fails (case-insensitive in TextCompare) */
    CHECK(dict->lpVtbl->Add(dict, &k1_upper, &v1) == (HRESULT)0x800A01C9);
    /* Changing CompareMode when non-empty fails */
    CHECK(FAILED(dict->lpVtbl->put_CompareMode(dict, 0)));

    VARIANT_BOOL ex = VARIANT_FALSE;
    CHECK(dict->lpVtbl->Exists(dict, &k1_upper, &ex) == S_OK && ex == VARIANT_TRUE);

    VARIANT got;
    VariantInit(&got);
    CHECK(dict->lpVtbl->get_Item(dict, &k1_upper, &got) == S_OK && got.vt == VT_I4 && got.lVal == 42);
    VariantClear(&got);

    VARIANT k2, v2;
    VariantInit(&k2); k2.vt = VT_BSTR; k2.bstrVal = SysAllocString(L"Beta");
    VariantInit(&v2); v2.vt = VT_BSTR; v2.bstrVal = SysAllocString(L"Hello");
    CHECK(dict->lpVtbl->put_Item(dict, &k2, &v2) == S_OK);

    LONG cnt = 0;
    CHECK(dict->lpVtbl->get_Count(dict, &cnt) == S_OK && cnt == 2);

    /* Keys() & Items() SAFEARRAYs */
    VARIANT keys, items;
    VariantInit(&keys); VariantInit(&items);
    CHECK(dict->lpVtbl->Keys(dict, &keys) == S_OK && keys.vt == (VT_ARRAY | VT_VARIANT));
    CHECK(dict->lpVtbl->Items(dict, &items) == S_OK && items.vt == (VT_ARRAY | VT_VARIANT));
    if (keys.vt == (VT_ARRAY | VT_VARIANT)) {
        LONG ub = -1;
        CHECK(SafeArrayGetUBound(keys.parray, 1, &ub) == S_OK && ub == 1);
    }
    VariantClear(&keys);
    VariantClear(&items);

    /* IDispatch::GetIDsOfNames + Invoke(Count) */
    LPOLESTR nm = (LPOLESTR)L"Count";
    DISPID dispid = -1;
    CHECK(dict->lpVtbl->GetIDsOfNames(dict, &IID_NULL, &nm, 1, 0, &dispid) == S_OK && dispid == 2);
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VARIANT dres;
    VariantInit(&dres);
    CHECK(dict->lpVtbl->Invoke(dict, dispid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &dres, NULL, NULL) == S_OK);
    CHECK(dres.vt == VT_I4 && dres.lVal == 2);

    /* Remove & RemoveAll */
    CHECK(dict->lpVtbl->Remove(dict, &k1) == S_OK);
    CHECK(dict->lpVtbl->get_Count(dict, &cnt) == S_OK && cnt == 1);
    CHECK(dict->lpVtbl->Remove(dict, &k1) == (HRESULT)0x800A802B);
    CHECK(dict->lpVtbl->RemoveAll(dict) == S_OK);
    CHECK(dict->lpVtbl->get_Count(dict, &cnt) == S_OK && cnt == 0);

    /* Invalid pointer safety */
    CHECK(dict->lpVtbl->get_Count(dict, NULL) == E_POINTER);
    CHECK(dict->lpVtbl->Exists(dict, &k1, NULL) == (HRESULT)0x800A0005); /* Win11 26100 CTL_E_ILLEGALFUNCTIONCALL */

    VariantClear(&k1); VariantClear(&k1_upper); VariantClear(&k2); VariantClear(&v2);
    dict->lpVtbl->Release(dict);
}

static void test_fso_and_textstream(void)
{
    IFileSystem3_c *fso = NULL;
    CHECK(CoCreateInstance(&kAll59[5].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSystem3_, (void **)&fso) == S_OK && fso != NULL);
    if (!fso) return;

    BSTR p = SysAllocString(L"C:\\Users\\Test\\report.txt");
    BSTR out = NULL;
    CHECK(fso->lpVtbl->GetFileName(fso, p, &out) == S_OK && out && wcscmp(out, L"report.txt") == 0);
    SysFreeString(out); out = NULL;
    CHECK(fso->lpVtbl->GetBaseName(fso, p, &out) == S_OK && out && wcscmp(out, L"report") == 0);
    SysFreeString(out); out = NULL;
    CHECK(fso->lpVtbl->GetExtensionName(fso, p, &out) == S_OK && out && wcscmp(out, L"txt") == 0);
    SysFreeString(out); out = NULL;
    CHECK(fso->lpVtbl->GetParentFolderName(fso, p, &out) == S_OK && out && wcscmp(out, L"C:\\Users\\Test") == 0);
    SysFreeString(out); out = NULL;
    CHECK(fso->lpVtbl->GetDriveName(fso, p, &out) == S_OK && out && wcscmp(out, L"C:") == 0);
    SysFreeString(out); out = NULL;

    BSTR b1 = SysAllocString(L"C:\\Dir"), b2 = SysAllocString(L"sub.dat");
    CHECK(fso->lpVtbl->BuildPath(fso, b1, b2, &out) == S_OK && out && wcscmp(out, L"C:\\Dir\\sub.dat") == 0);
    SysFreeString(out); SysFreeString(b1); SysFreeString(b2); SysFreeString(p);

    BSTR tmpname = NULL;
    CHECK(fso->lpVtbl->GetTempName(fso, &tmpname) == S_OK && tmpname && wcslen(tmpname) > 4);
    SysFreeString(tmpname);

    VARIANT_BOOL ex = VARIANT_FALSE;
    BSTR cdrv = SysAllocString(L"C:");
    CHECK(fso->lpVtbl->DriveExists(fso, cdrv, &ex) == S_OK && ex == VARIANT_TRUE);
    SysFreeString(cdrv);

    IFolder_c *tmpfld = NULL;
    CHECK(fso->lpVtbl->GetSpecialFolder(fso, 2 /* TemporaryFolder */, &tmpfld) == S_OK && tmpfld != NULL);
    BSTR tmppath = NULL;
    if (tmpfld) {
        CHECK(tmpfld->lpVtbl->get_Path(tmpfld, &tmppath) == S_OK && tmppath && wcslen(tmppath) > 0);
        tmpfld->lpVtbl->Release(tmpfld);
    }

    if (tmppath) {
        BSTR subnm = SysAllocString(L"tt_fso_486_dir");
        BSTR dirpath = NULL;
        CHECK(fso->lpVtbl->BuildPath(fso, tmppath, subnm, &dirpath) == S_OK && dirpath);
        SysFreeString(subnm);
        /* Clean any stale dir */
        fso->lpVtbl->DeleteFolder(fso, dirpath, VARIANT_TRUE);

        IFolder_c *created = NULL;
        CHECK(fso->lpVtbl->CreateFolder(fso, dirpath, &created) == S_OK && created != NULL);
        if (created) created->lpVtbl->Release(created);
        CHECK(fso->lpVtbl->FolderExists(fso, dirpath, &ex) == S_OK && ex == VARIANT_TRUE);

        BSTR fnm = SysAllocString(L"hello.txt");
        BSTR filepath = NULL;
        CHECK(fso->lpVtbl->BuildPath(fso, dirpath, fnm, &filepath) == S_OK && filepath);
        SysFreeString(fnm);

        ITextStream_c *ts = NULL;
        CHECK(fso->lpVtbl->CreateTextFile(fso, filepath, VARIANT_TRUE, VARIANT_FALSE, &ts) == S_OK && ts != NULL);
        if (ts) {
            BSTR l1 = SysAllocString(L"line one");
            BSTR l2 = SysAllocString(L"line two");
            CHECK(ts->lpVtbl->WriteLine(ts, l1) == S_OK);
            CHECK(ts->lpVtbl->Write(ts, l2) == S_OK);
            CHECK(ts->lpVtbl->Close(ts) == S_OK);
            SysFreeString(l1); SysFreeString(l2);
            ts->lpVtbl->Release(ts);
        }

        CHECK(fso->lpVtbl->FileExists(fso, filepath, &ex) == S_OK && ex == VARIANT_TRUE);

        ts = NULL;
        CHECK(fso->lpVtbl->OpenTextFile(fso, filepath, 1 /* ForReading */, VARIANT_FALSE, 0, &ts) == S_OK && ts != NULL);
        if (ts) {
            BSTR r1 = NULL, r2 = NULL;
            CHECK(ts->lpVtbl->ReadLine(ts, &r1) == S_OK && r1 && wcscmp(r1, L"line one") == 0);
            CHECK(ts->lpVtbl->ReadAll(ts, &r2) == S_FALSE && r2 && wcscmp(r2, L"line two") == 0); /* Win11 26100 ReadAll -> S_FALSE at EOF */
            VARIANT_BOOL eos = VARIANT_FALSE;
            CHECK(ts->lpVtbl->get_AtEndOfStream(ts, &eos) == S_OK && eos == VARIANT_TRUE);
            CHECK(ts->lpVtbl->Close(ts) == S_OK);
            SysFreeString(r1); SysFreeString(r2);
            ts->lpVtbl->Release(ts);
        }

        CHECK(fso->lpVtbl->DeleteFile(fso, filepath, VARIANT_TRUE) == S_OK);
        CHECK(fso->lpVtbl->FileExists(fso, filepath, &ex) == S_OK && ex == VARIANT_FALSE);
        CHECK(fso->lpVtbl->DeleteFolder(fso, dirpath, VARIANT_TRUE) == S_OK);
        CHECK(fso->lpVtbl->FolderExists(fso, dirpath, &ex) == S_OK && ex == VARIANT_FALSE);
        SysFreeString(filepath);
        SysFreeString(dirpath);
        SysFreeString(tmppath);
    }

    CHECK(fso->lpVtbl->GetFileName(fso, NULL, NULL) == E_POINTER);
    fso->lpVtbl->Release(fso);
}

static void test_wsh_shell_and_network(void)
{
    IWshShell3_c *sh = NULL;
    CHECK(CoCreateInstance(&kAll59[14].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IWshShell3_, (void **)&sh) == S_OK && sh != NULL);
    if (sh) {
        /* ExpandEnvironmentStrings */
        SetEnvironmentVariableW(L"TT_WSH_486_VAR", L"TitaniaOK");
        BSTR src = SysAllocString(L"val=%TT_WSH_486_VAR%!");
        BSTR dst = NULL;
        CHECK(sh->lpVtbl->ExpandEnvironmentStrings(sh, src, &dst) == S_OK && dst && wcscmp(dst, L"val=TitaniaOK!") == 0);
        SysFreeString(src); SysFreeString(dst);

        /* Environment */
        IWshEnvironment_c *env = NULL;
        CHECK(sh->lpVtbl->get_Environment(sh, NULL, &env) == S_OK && env != NULL);
        if (env) {
            BSTR k = SysAllocString(L"TT_WSH_486_VAR");
            BSTR v = NULL;
            CHECK(env->lpVtbl->get_Item(env, k, &v) == S_OK && v && wcscmp(v, L"TitaniaOK") == 0);
            SysFreeString(k); SysFreeString(v);
            env->lpVtbl->Release(env);
        }

        /* CurrentDirectory */
        BSTR cwd = NULL;
        CHECK(sh->lpVtbl->get_CurrentDirectory(sh, &cwd) == S_OK && cwd && wcslen(cwd) > 0);
        SysFreeString(cwd);

        /* SpecialFolders */
        IWshCollection_c *sf = NULL;
        CHECK(sh->lpVtbl->get_SpecialFolders(sh, &sf) == S_OK && sf != NULL);
        if (sf) {
            LONG cnt = 0;
            CHECK(sf->lpVtbl->Count(sf, &cnt) == S_OK && cnt > 0);
            VARIANT idx, val;
            VariantInit(&idx); idx.vt = VT_BSTR; idx.bstrVal = SysAllocString(L"Desktop");
            VariantInit(&val);
            CHECK(sf->lpVtbl->Item(sf, &idx, &val) == S_OK && val.vt == VT_BSTR);
            VariantClear(&idx); VariantClear(&val);
            sf->lpVtbl->Release(sf);
        }

        /* RegWrite / RegRead / RegDelete */
        BSTR rsz_path = SysAllocString(L"HKCU\\Software\\TitaniaTest486\\Greeting");
        BSTR rdw_path = SysAllocString(L"HKCU\\Software\\TitaniaTest486\\Answer");
        BSTR rkey_path = SysAllocString(L"HKCU\\Software\\TitaniaTest486\\");
        VARIANT vsz, tsz, vdw, tdw, out;
        VariantInit(&vsz); vsz.vt = VT_BSTR; vsz.bstrVal = SysAllocString(L"HelloReg");
        VariantInit(&tsz); tsz.vt = VT_BSTR; tsz.bstrVal = SysAllocString(L"REG_SZ");
        VariantInit(&vdw); vdw.vt = VT_I4; vdw.lVal = 1337;
        VariantInit(&tdw); tdw.vt = VT_BSTR; tdw.bstrVal = SysAllocString(L"REG_DWORD");
        CHECK(sh->lpVtbl->RegWrite(sh, rsz_path, &vsz, &tsz) == S_OK);
        CHECK(sh->lpVtbl->RegWrite(sh, rdw_path, &vdw, &tdw) == S_OK);

        VariantInit(&out);
        CHECK(sh->lpVtbl->RegRead(sh, rsz_path, &out) == S_OK && out.vt == VT_BSTR && wcscmp(out.bstrVal, L"HelloReg") == 0);
        VariantClear(&out);
        CHECK(sh->lpVtbl->RegRead(sh, rdw_path, &out) == S_OK && out.vt == VT_I4 && out.lVal == 1337);
        VariantClear(&out);

        CHECK(sh->lpVtbl->RegDelete(sh, rsz_path) == S_OK);
        CHECK(sh->lpVtbl->RegDelete(sh, rdw_path) == S_OK);
        CHECK(sh->lpVtbl->RegDelete(sh, rkey_path) == S_OK);
        VariantClear(&vsz); VariantClear(&tsz); VariantClear(&tdw);
        SysFreeString(rsz_path); SysFreeString(rdw_path); SysFreeString(rkey_path);

        /* CreateShortcut */
        WCHAR tmp[512];
        GetTempPathW(512, tmp);
        wcscat(tmp, L"tt_wsh_486_test.lnk");
        DeleteFileW(tmp);
        BSTR lnkpath = SysAllocString(tmp);
        IDispatch *sc_disp = NULL;
        CHECK(sh->lpVtbl->CreateShortcut(sh, lnkpath, &sc_disp) == S_OK && sc_disp != NULL);
        if (sc_disp) {
            IWshShortcut_c *sc = NULL;
            CHECK(IDispatch_QueryInterface(sc_disp, &IID_IWshShortcut_, (void **)&sc) == S_OK && sc != NULL);
            if (sc) {
                BSTR tgt = SysAllocString(L"C:\\Windows\\notepad.exe");
                BSTR desc = SysAllocString(L"Test shortcut");
                CHECK(sc->lpVtbl->put_TargetPath(sc, tgt) == S_OK);
                CHECK(sc->lpVtbl->put_Description(sc, desc) == S_OK);
                CHECK(sc->lpVtbl->Save(sc) == S_OK);
                CHECK(GetFileAttributesW(tmp) != INVALID_FILE_ATTRIBUTES);
                SysFreeString(tgt); SysFreeString(desc);
                sc->lpVtbl->Release(sc);
            }
            IDispatch_Release(sc_disp);
        }
        DeleteFileW(tmp);
        SysFreeString(lnkpath);
        sh->lpVtbl->Release(sh);
    }

    IWshNetwork2_c *net = NULL;
    CHECK(CoCreateInstance(&kAll59[13].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IWshNetwork2_, (void **)&net) == S_OK && net != NULL);
    if (net) {
        BSTR cn = NULL, un = NULL, ud = NULL;
        CHECK(net->lpVtbl->get_ComputerName(net, &cn) == S_OK && cn && wcslen(cn) > 0);
        CHECK(net->lpVtbl->get_UserName(net, &un) == S_OK && un && wcslen(un) > 0);
        CHECK(net->lpVtbl->get_UserDomain(net, &ud) == S_OK && ud && wcslen(ud) > 0);
        SysFreeString(cn); SysFreeString(un); SysFreeString(ud);
        net->lpVtbl->Release(net);
    }
}

static void test_regexp(void)
{
    IRegExp2_c *re = NULL;
    CHECK(CoCreateInstance(&kAll59[21].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IRegExp2_, (void **)&re) == S_OK && re != NULL);
    if (!re) return;

    /* Tear-off IRegExp canonical IUnknown identity */
    IUnknown *u1 = NULL, *u2 = NULL, *re1 = NULL;
    CHECK(re->lpVtbl->QueryInterface(re, &IID_IUnknown, (void **)&u1) == S_OK);
    CHECK(re->lpVtbl->QueryInterface(re, &IID_IRegExp_, (void **)&re1) == S_OK && re1 != NULL);
    if (re1) {
        CHECK(IUnknown_QueryInterface(re1, &IID_IUnknown, (void **)&u2) == S_OK && u2 == u1);
        if (u2) IUnknown_Release(u2);
        IUnknown_Release(re1);
    }
    if (u1) IUnknown_Release(u1);

    BSTR pat = SysAllocString(L"(\\w+)=(\\d+)");
    BSTR src = SysAllocString(L"foo=12 bar=345");
    CHECK(re->lpVtbl->put_Pattern(re, pat) == S_OK);
    CHECK(re->lpVtbl->put_Global(re, VARIANT_TRUE) == S_OK);
    CHECK(re->lpVtbl->put_IgnoreCase(re, VARIANT_TRUE) == S_OK);

    VARIANT_BOOL matched = VARIANT_FALSE;
    CHECK(re->lpVtbl->Test(re, src, &matched) == S_OK && matched == VARIANT_TRUE);

    IDispatch *mc_disp = NULL;
    CHECK(re->lpVtbl->Execute(re, src, &mc_disp) == S_OK && mc_disp != NULL);
    if (mc_disp) {
        IMatchColl2_c *mc = NULL;
        CHECK(IDispatch_QueryInterface(mc_disp, &IID_IMatchColl2_, (void **)&mc) == S_OK && mc != NULL);
        if (mc) {
            LONG cnt = 0;
            CHECK(mc->lpVtbl->get_Count(mc, &cnt) == S_OK && cnt == 2);
            IDispatch *m_disp = NULL;
            CHECK(mc->lpVtbl->get_Item(mc, 1, &m_disp) == S_OK && m_disp != NULL);
            if (m_disp) {
                IMatch2_c *m = NULL;
                CHECK(IDispatch_QueryInterface(m_disp, &IID_IMatch2_, (void **)&m) == S_OK && m != NULL);
                if (m) {
                    BSTR val = NULL;
                    LONG fi = -1, len = -1;
                    CHECK(m->lpVtbl->get_Value(m, &val) == S_OK && val && wcscmp(val, L"bar=345") == 0);
                    CHECK(m->lpVtbl->get_FirstIndex(m, &fi) == S_OK && fi == 7);
                    CHECK(m->lpVtbl->get_Length(m, &len) == S_OK && len == 7);
                    SysFreeString(val);
                    IDispatch *sm_disp = NULL;
                    CHECK(m->lpVtbl->get_SubMatches(m, &sm_disp) == S_OK && sm_disp != NULL);
                    if (sm_disp) {
                        ISubMatches_c *sm = NULL;
                        CHECK(IDispatch_QueryInterface(sm_disp, &IID_ISubMatches_, (void **)&sm) == S_OK && sm != NULL);
                        if (sm) {
                            LONG sc = 0;
                            CHECK(sm->lpVtbl->get_Count(sm, &sc) == S_OK && sc == 2);
                            VARIANT s0, s1;
                            VariantInit(&s0); VariantInit(&s1);
                            CHECK(sm->lpVtbl->get_Item(sm, 0, &s0) == S_OK && s0.vt == VT_BSTR && wcscmp(s0.bstrVal, L"bar") == 0);
                            CHECK(sm->lpVtbl->get_Item(sm, 1, &s1) == S_OK && s1.vt == VT_BSTR && wcscmp(s1.bstrVal, L"345") == 0);
                            VariantClear(&s0); VariantClear(&s1);
                            sm->lpVtbl->Release(sm);
                        }
                        IDispatch_Release(sm_disp);
                    }
                    m->lpVtbl->Release(m);
                }
                IDispatch_Release(m_disp);
            }
            mc->lpVtbl->Release(mc);
        }
        IDispatch_Release(mc_disp);
    }

    /* Replace with capture groups */
    VARIANT repl;
    VariantInit(&repl); repl.vt = VT_BSTR; repl.bstrVal = SysAllocString(L"$2:$1");
    BSTR replaced = NULL;
    CHECK(re->lpVtbl->Replace(re, src, repl, &replaced) == S_OK && replaced && wcscmp(replaced, L"12:foo 345:bar") == 0);
    SysFreeString(replaced);
    VariantClear(&repl);

    /* Invalid regex fails gracefully without crash */
    BSTR badpat = SysAllocString(L"[unclosed(");
    CHECK(re->lpVtbl->put_Pattern(re, badpat) == S_OK);
    CHECK(FAILED(re->lpVtbl->Test(re, src, &matched)));
    SysFreeString(badpat);

    SysFreeString(pat); SysFreeString(src);
    re->lpVtbl->Release(re);
}

static void test_activescript_and_scriptcontrol(void)
{
    /* VBScript & JScript IActiveScript + IActiveScriptParse + IObjectSafety */
    const GUID *engines[2] = { &kAll59[18].clsid, &kAll59[22].clsid };
    for (int e = 0; e < 2; e++) {
        IActiveScript_c *as = NULL;
        CHECK(CoCreateInstance(engines[e], NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_, (void **)&as) == S_OK && as != NULL);
        if (!as) continue;

        IActiveScriptParse_c *asp = NULL;
        IUnknown *pp2 = NULL;
        IObjectSafety_c *os = NULL;
        CHECK(as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_, (void **)&asp) == S_OK && asp != NULL);
        CHECK(as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParseProc2_, (void **)&pp2) == S_OK && pp2 != NULL);
        CHECK(as->lpVtbl->QueryInterface(as, &IID_IObjectSafety_, (void **)&os) == S_OK && os != NULL);

        /* Canonical identity across tear-offs */
        IUnknown *u0 = NULL, *u1 = NULL, *u2 = NULL;
        CHECK(as->lpVtbl->QueryInterface(as, &IID_IUnknown, (void **)&u0) == S_OK);
        if (asp) CHECK(asp->lpVtbl->QueryInterface(asp, &IID_IUnknown, (void **)&u1) == S_OK && u1 == u0);
        if (os)  CHECK(os->lpVtbl->QueryInterface(os, &IID_IUnknown, (void **)&u2) == S_OK && u2 == u0);
        if (u0) IUnknown_Release(u0);
        if (u1) IUnknown_Release(u1);
        if (u2) IUnknown_Release(u2);

        if (asp) {
            CHECK(asp->lpVtbl->InitNew(asp) == S_OK);
            VARIANT res;
            VariantInit(&res);
            CHECK(asp->lpVtbl->ParseScriptText(asp, L"6 * 7", NULL, NULL, NULL, 0, 0, 0x20 /* ISEXPRESSION */, &res, NULL) == S_OK);
            CHECK((res.vt == VT_I2 && res.iVal == 42) || (res.vt == VT_I4 && res.lVal == 42));
            VariantClear(&res);
            asp->lpVtbl->Release(asp);
        }
        if (os) {
            DWORD supp = 0, en = 0;
            /* Windows: untrusted data, IDispatchEx, security manager; not INTERFACESAFE_FOR_UNTRUSTED_CALLER (E_FAIL) */
            CHECK(os->lpVtbl->GetInterfaceSafetyOptions(os, &IID_IActiveScript_, &supp, &en) == S_OK && supp == 0xe && en == 4);
            CHECK(os->lpVtbl->SetInterfaceSafetyOptions(os, &IID_IActiveScript_, 3, 1) == E_FAIL);
            CHECK(os->lpVtbl->SetInterfaceSafetyOptions(os, &IID_IActiveScript_, 2, 2) == S_OK);
            CHECK(os->lpVtbl->GetInterfaceSafetyOptions(os, &IID_IActiveScript_, &supp, &en) == S_OK && en == 6);
            os->lpVtbl->Release(os);
        }
        if (pp2) IUnknown_Release(pp2);

        LONG st = -1;
        /* Win11 10.0.26100: SetScriptState(STARTED) before SetScriptSite returns E_UNEXPECTED */
        CHECK(as->lpVtbl->SetScriptState(as, 1 /* STARTED */) == E_UNEXPECTED);
        CHECK(as->lpVtbl->GetScriptState(as, &st) == S_OK && st == 0 /* UNINITIALIZED */);
        CHECK(as->lpVtbl->Close(as) == S_OK);
        CHECK(as->lpVtbl->GetScriptState(as, &st) == S_OK && st == 4 /* CLOSED */);
        as->lpVtbl->Release(as);
    }

    /* ScriptControl (32-bit WOW64-only on Win11 26100, sweep101 msscript) */
#ifndef _WIN64
    IScriptControl_c *sc = NULL;
    CHECK(CoCreateInstance(&kAll59[30].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IScriptControl_, (void **)&sc) == S_OK && sc != NULL);
    if (sc) {
        BSTR lang = SysAllocString(L"VBScript");
        BSTR got = NULL;
        CHECK(sc->lpVtbl->put_Language(sc, lang) == S_OK);
        CHECK(sc->lpVtbl->get_Language(sc, &got) == S_OK && got && wcscmp(got, L"VBScript") == 0);
        SysFreeString(lang); SysFreeString(got);

        BSTR expr = SysAllocString(L"10 + 25");
        VARIANT res;
        VariantInit(&res);
        CHECK(sc->lpVtbl->Eval(sc, expr, &res) == S_OK && res.vt == VT_I2 && res.iVal == 35);
        SysFreeString(expr);
        sc->lpVtbl->Release(sc);
    }
#endif
}

static void test_msxml_sax_and_ns(void)
{
    /* SAXXMLReader60 -> MXXMLWriter60 round-trip */
    ISAXXMLReader_c *rdr = NULL;
    IMXWriter_c *wtr = NULL;
    CHECK(CoCreateInstance(&kAll59[49].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXXMLReader_, (void **)&rdr) == S_OK && rdr != NULL);
    CHECK(CoCreateInstance(&kAll59[47].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IMXWriter_, (void **)&wtr) == S_OK && wtr != NULL);
    if (rdr && wtr) {
        CHECK(wtr->lpVtbl->put_omitXMLDeclaration(wtr, VARIANT_TRUE) == S_OK);
        IUnknown *ch = NULL;
        CHECK(wtr->lpVtbl->QueryInterface(wtr, &IID_ISAXContentHandler_, (void **)&ch) == S_OK && ch != NULL);
        if (ch) {
            /* Identity check across IMXWriter / ISAXContentHandler tear-off */
            IUnknown *uw = NULL, *uc = NULL;
            CHECK(wtr->lpVtbl->QueryInterface(wtr, &IID_IUnknown, (void **)&uw) == S_OK);
            CHECK(IUnknown_QueryInterface(ch, &IID_IUnknown, (void **)&uc) == S_OK && uc == uw);
            if (uw) IUnknown_Release(uw);
            if (uc) IUnknown_Release(uc);

            CHECK(rdr->lpVtbl->putContentHandler(rdr, ch) == S_OK);
            VARIANT inp;
            VariantInit(&inp);
            inp.vt = VT_BSTR;
            inp.bstrVal = SysAllocString(L"<root id=\"7\"><item>a &amp; b</item></root>");
            CHECK(rdr->lpVtbl->parse(rdr, inp) == S_OK);
            VariantClear(&inp);

            VARIANT out;
            VariantInit(&out);
            CHECK(wtr->lpVtbl->get_output(wtr, &out) == S_OK && out.vt == VT_BSTR && out.bstrVal != NULL);
            if (out.vt == VT_BSTR && out.bstrVal) {
                CHECK(wcsstr(out.bstrVal, L"<root id=\"7\"><item>a &amp; b</item></root>") != NULL);
            }
            VariantClear(&out);
            IUnknown_Release(ch);
        }
    }
    if (rdr) rdr->lpVtbl->Release(rdr);
    if (wtr) wtr->lpVtbl->Release(wtr);

    /* MXNamespaceManager60 */
    IMXNamespaceManager_c *ns = NULL;
    CHECK(CoCreateInstance(&kAll59[46].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IMXNamespaceManager_, (void **)&ns) == S_OK && ns != NULL);
    if (ns) {
        CHECK(ns->lpVtbl->pushContext(ns) == S_OK);
        CHECK(ns->lpVtbl->declarePrefix(ns, L"app", L"urn:titania:test") == S_OK);
        WCHAR buf[64] = { 0 };
        int cch = 64;
        CHECK(ns->lpVtbl->getURI(ns, L"app", NULL, buf, &cch) == S_OK && wcscmp(buf, L"urn:titania:test") == 0);
        CHECK(ns->lpVtbl->popContext(ns) == S_OK);
        cch = 64;
        CHECK(ns->lpVtbl->getURI(ns, L"app", NULL, buf, &cch) == S_FALSE);

        /* Tear-off IVBMXNamespaceManager identity */
        IUnknown *u0 = NULL, *u1 = NULL, *vb = NULL;
        CHECK(ns->lpVtbl->QueryInterface(ns, &IID_IUnknown, (void **)&u0) == S_OK);
        CHECK(ns->lpVtbl->QueryInterface(ns, &IID_IVBMXNamespaceMgr_, (void **)&vb) == S_OK && vb != NULL);
        if (vb) {
            CHECK(IUnknown_QueryInterface(vb, &IID_IUnknown, (void **)&u1) == S_OK && u1 == u0);
            if (u1) IUnknown_Release(u1);
            IUnknown_Release(vb);
        }
        if (u0) IUnknown_Release(u0);
        ns->lpVtbl->Release(ns);
    }

    /* SAXAttributes60 */
    IMXAttributes_c *mxa = NULL;
    CHECK(CoCreateInstance(&kAll59[48].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IMXAttributes_, (void **)&mxa) == S_OK && mxa != NULL);
    if (mxa) {
        BSTR empty = SysAllocString(L""), nm = SysAllocString(L"ver"), tp = SysAllocString(L"CDATA"), vl = SysAllocString(L"6.0");
        CHECK(mxa->lpVtbl->addAttribute(mxa, empty, nm, nm, tp, vl) == S_OK);
        ISAXAttributes_c *saxa = NULL;
        CHECK(mxa->lpVtbl->QueryInterface(mxa, &IID_ISAXAttributes_, (void **)&saxa) == S_OK && saxa != NULL);
        if (saxa) {
            int len = 0;
            CHECK(saxa->lpVtbl->getLength(saxa, &len) == S_OK && len == 1);
            const WCHAR *vp = NULL;
            int vlen = 0;
            CHECK(saxa->lpVtbl->getValueFromQName(saxa, L"ver", 3, &vp, &vlen) == S_OK && vlen == 3 && wcsncmp(vp, L"6.0", 3) == 0);
            saxa->lpVtbl->Release(saxa);
        }
        CHECK(mxa->lpVtbl->clear(mxa) == S_OK);
        SysFreeString(empty); SysFreeString(nm); SysFreeString(tp); SysFreeString(vl);
        mxa->lpVtbl->Release(mxa);
    }

    /* FreeThreadedXMLHTTP60 */
    IXMLHTTPRequest2_c *xhr = NULL;
    CHECK(CoCreateInstance(&kAll59[44].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest2_, (void **)&xhr) == S_OK && xhr != NULL);
    if (xhr) {
        CHECK(xhr->lpVtbl->Open(xhr, L"GET", L"https://example.invalid/", NULL, NULL, NULL, NULL, NULL) == S_OK);
        CHECK(xhr->lpVtbl->SetRequestHeader(xhr, L"X-Test", L"486") == S_OK);
        CHECK(xhr->lpVtbl->Abort(xhr) == S_OK);
        xhr->lpVtbl->Release(xhr);
    }
}

static void test_misc_classes(void)
{
    /* ITSProtocol tear-off identity */
    IUnknown *ip = NULL, *ipi = NULL, *u0 = NULL, *u1 = NULL;
    CHECK(CoCreateInstance(&kAll59[50].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol_, (void **)&ip) == S_OK && ip != NULL);
    if (ip) {
        CHECK(IUnknown_QueryInterface(ip, &IID_IUnknown, (void **)&u0) == S_OK);
        CHECK(IUnknown_QueryInterface(ip, &IID_IInternetProtInfo_, (void **)&ipi) == S_OK && ipi != NULL);
        if (ipi) {
            CHECK(IUnknown_QueryInterface(ipi, &IID_IUnknown, (void **)&u1) == S_OK && u1 == u0);
            if (u1) IUnknown_Release(u1);
            IUnknown_Release(ipi);
        }
        if (u0) IUnknown_Release(u0);
        IUnknown_Release(ip);
    }

    /* infosoft wb_Neutral IWordBreaker */
    IWordBreaker_c *wb = NULL;
    CHECK(CoCreateInstance(&kAll59[58].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IWordBreaker_, (void **)&wb) == S_OK && wb != NULL);
    if (wb) {
        BOOL lic = TRUE;
        CHECK(wb->lpVtbl->Init(wb, TRUE, 64, &lic) == S_OK && lic == FALSE);
        const WCHAR *txt = L"hello, titania world";
        TEXT_SOURCE_c ts = { NULL, txt, (ULONG)wcslen(txt), 0 };
        TestWordSink sink;
        memset(&sink, 0, sizeof sink);
        sink.lpVtbl = &g_ws_vtbl;
        CHECK(wb->lpVtbl->BreakText(wb, &ts, &sink, NULL) == S_OK);
        CHECK(sink.count == 3 && wcscmp(sink.words[0], L"hello") == 0 &&
              wcscmp(sink.words[1], L"titania") == 0 && wcscmp(sink.words[2], L"world") == 0);
        wb->lpVtbl->Release(wb);
    }
}

static void test_rev486_regressions(void)
{
    /* C1: NeutralWordBreaker::BreakText clamps to probed window and rejects unmapped tail */
    {
        IWordBreaker_c *wb = NULL;
        CHECK(CoCreateInstance(&kAll59[58].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IWordBreaker_, (void **)&wb) == S_OK && wb != NULL);
        if (wb) {
            BOOL lic = TRUE;
            CHECK(wb->lpVtbl->Init(wb, TRUE, 0x7FFFFFFFu, &lic) == S_OK);
            TestWordSink sink;
            memset(&sink, 0, sizeof sink);
            sink.lpVtbl = &g_ws_vtbl;

            /* Reserve 4 MiB, commit only first 2 MiB + 4 KiB filled with spaces so first 2 MiB window
             * is readable and subsequent space-scan would cross into the uncommitted guard if unclamped! */
            SIZE_T rsv = 4u * 1024u * 1024u;
            SIZE_T cmt = (2u * 1024u * 1024u) + 4096u;
            WCHAR *mem = (WCHAR *)VirtualAlloc(NULL, rsv, MEM_RESERVE, PAGE_NOACCESS);
            CHECK(mem != NULL);
            if (mem) {
                CHECK(VirtualAlloc(mem, cmt, MEM_COMMIT, PAGE_READWRITE) != NULL);
                for (SIZE_T i = 0; i < cmt / sizeof(WCHAR); i++) mem[i] = L' ';
                TEXT_SOURCE_c ts = { NULL, mem, 0xFFFFFFFFu, 0 };
                CHECK(wb->lpVtbl->BreakText(wb, &ts, &sink, NULL) == E_INVALIDARG);
                VirtualFree(mem, 0, MEM_RELEASE);
            }
            wb->lpVtbl->Release(wb);
        }
    }

    /* C2: Invalid IUnknown* probe in MXWriter::put_output, SAXXMLReader::parse, XMLParser::SetInput */
    {
        IUnknown *bogus = (IUnknown *)(uintptr_t)0x1234;
        VARIANT vbogus;
        VariantInit(&vbogus);
        vbogus.vt = VT_UNKNOWN;
        vbogus.punkVal = bogus;

        IMXWriter_c *wtr = NULL;
        CHECK(CoCreateInstance(&kAll59[47].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IMXWriter_, (void **)&wtr) == S_OK && wtr != NULL);
        if (wtr) {
            CHECK(wtr->lpVtbl->put_output(wtr, vbogus) == E_INVALIDARG);
            wtr->lpVtbl->Release(wtr);
        }

        ISAXXMLReader_c *rdr = NULL;
        CHECK(CoCreateInstance(&kAll59[49].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXXMLReader_, (void **)&rdr) == S_OK && rdr != NULL);
        if (rdr) {
            CHECK(rdr->lpVtbl->parse(rdr, vbogus) == E_INVALIDARG);
            rdr->lpVtbl->Release(rdr);
        }

        IXMLParser_c *xp = NULL;
        CHECK(CoCreateInstance(&kAll59[42].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLParser_, (void **)&xp) == S_OK && xp != NULL);
        if (xp) {
            CHECK(xp->lpVtbl->SetInput(xp, bogus) == E_INVALIDARG);
            xp->lpVtbl->Release(xp);
        }
    }

    /* C3 & L1: Dictionary VT_BYREF|VT_BSTR deep-copy (no dangling ptr) + invalid COM ptr + Invoke HashVal/_NewEnum */
    {
        IDictionary_c *dict = NULL;
        CHECK(CoCreateInstance(&kAll59[0].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IDictionary_, (void **)&dict) == S_OK && dict != NULL);
        if (dict) {
            BSTR tmp_k = SysAllocString(L"byref_key");
            BSTR tmp_v = SysAllocString(L"byref_val_alive");
            VARIANT vk, vv;
            VariantInit(&vk); vk.vt = VT_BYREF | VT_BSTR; vk.pbstrVal = &tmp_k;
            VariantInit(&vv); vv.vt = VT_BYREF | VT_BSTR; vv.pbstrVal = &tmp_v;
            CHECK(dict->lpVtbl->Add(dict, &vk, &vv) == S_OK);
            /* Destroy caller's stack BSTRs immediately to verify deep-copy */
            SysFreeString(tmp_k); tmp_k = NULL;
            SysFreeString(tmp_v); tmp_v = NULL;

            VARIANT qk, got;
            VariantInit(&qk); qk.vt = VT_BSTR; qk.bstrVal = SysAllocString(L"byref_key");
            VariantInit(&got);
            CHECK(dict->lpVtbl->get_Item(dict, &qk, &got) == S_OK);
            CHECK(got.vt == VT_BSTR && got.bstrVal && wcscmp(got.bstrVal, L"byref_val_alive") == 0);
            VariantClear(&got);

            /* Invalid VT_UNKNOWN payload rejected safely */
            VARIANT badv;
            VariantInit(&badv); badv.vt = VT_UNKNOWN; badv.punkVal = (IUnknown *)(uintptr_t)0x1234;
            CHECK(dict->lpVtbl->put_Item(dict, &qk, &badv) == E_INVALIDARG);

            /* L1: Invoke HashVal (10) and _NewEnum (-4) */
            DISPPARAMS dp_hv = { &qk, NULL, 1, 0 };
            VARIANT hv; VariantInit(&hv);
            CHECK(dict->lpVtbl->Invoke(dict, 10, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_hv, &hv, NULL, NULL) == S_OK);
            CHECK(hv.vt == VT_I4);
            DISPPARAMS dp_en = { NULL, NULL, 0, 0 };
            VARIANT env; VariantInit(&env);
            CHECK(dict->lpVtbl->Invoke(dict, -4, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_en, &env, NULL, NULL) == S_OK);
            CHECK(env.vt == VT_UNKNOWN && env.punkVal != NULL);
            VariantClear(&env);

            VariantClear(&qk);
            dict->lpVtbl->Release(dict);
        }
    }

    /* H2: eval_simple_expr INT64_MIN / -1 and signed overflow do NOT SIGFPE (msscript.ocx is 32-bit-only on Win11) */
#ifndef _WIN64
    {
        IScriptControl_c *sc = NULL;
        CHECK(CoCreateInstance(&kAll59[30].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IScriptControl_, (void **)&sc) == S_OK && sc != NULL);
        if (sc) {
            BSTR lang = SysAllocString(L"VBScript");
            CHECK(sc->lpVtbl->put_Language(sc, lang) == S_OK);
            SysFreeString(lang);
            BSTR e1 = SysAllocString(L"-9223372036854775808 / -1");
            BSTR e2 = SysAllocString(L"9223372036854775807 + 1");
            VARIANT r1, r2;
            VariantInit(&r1); VariantInit(&r2);
            CHECK(sc->lpVtbl->Eval(sc, e1, &r1) == S_OK && r1.vt == VT_R8);
            CHECK(sc->lpVtbl->Eval(sc, e2, &r2) == S_OK && r2.vt == VT_R8);
            VariantClear(&r1); VariantClear(&r2);
            SysFreeString(e1); SysFreeString(e2);
            sc->lpVtbl->Release(sc);
        }
    }
#endif

    /* H3: SAXXMLReader60 prohibit-dtd defaults TRUE and rejects <!DOCTYPE>; SAXXMLReader30 defaults FALSE */
    {
        ISAXXMLReader_c *r6 = NULL, *r3 = NULL;
        CHECK(CoCreateInstance(&kAll59[49].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXXMLReader_, (void **)&r6) == S_OK && r6 != NULL);
        CHECK(CoCreateInstance(&kAll59[39].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXXMLReader_, (void **)&r3) == S_OK && r3 != NULL);
        VARIANT dtd_xml;
        VariantInit(&dtd_xml);
        dtd_xml.vt = VT_BSTR;
        dtd_xml.bstrVal = SysAllocString(L"<!DOCTYPE foo [<!ELEMENT foo ANY>]><foo/>");
        if (r6) {
            VARIANT_BOOL pd = VARIANT_FALSE;
            CHECK(r6->lpVtbl->getFeature(r6, L"prohibit-dtd", &pd) == S_OK && pd == VARIANT_TRUE);
            CHECK(FAILED(r6->lpVtbl->parse(r6, dtd_xml)));
            CHECK(r6->lpVtbl->putFeature(r6, L"prohibit-dtd", VARIANT_FALSE) == S_OK);
            CHECK(r6->lpVtbl->parse(r6, dtd_xml) == S_OK);
            r6->lpVtbl->Release(r6);
        }
        if (r3) {
            VARIANT_BOOL pd = VARIANT_TRUE;
            CHECK(r3->lpVtbl->getFeature(r3, L"prohibit-dtd", &pd) == S_OK && pd == VARIANT_FALSE);
            CHECK(r3->lpVtbl->parse(r3, dtd_xml) == S_OK);
            r3->lpVtbl->Release(r3);
        }
        VariantClear(&dtd_xml);
    }

    /* H18F-14: RegExp::Replace is uncapped (no artificial 32 MiB kMaxReplaceOut cap) */
    {
        IRegExp2_c *re = NULL;
        CHECK(CoCreateInstance(&kAll59[21].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IRegExp2_, (void **)&re) == S_OK && re != NULL);
        if (re) {
            /* 10000 'a's, match 'a' globally, replace each with "$'$`" (9999 * 10000 = 99,990,000 chars > old 32 MiB cap) */
            WCHAR *big = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 10001 * sizeof(WCHAR));
            CHECK(big != NULL);
            if (big) {
                for (int i = 0; i < 10000; i++) big[i] = L'a';
                big[10000] = 0;
                BSTR pat = SysAllocString(L"a");
                BSTR src = SysAllocString(big);
                VARIANT rep; VariantInit(&rep); rep.vt = VT_BSTR; rep.bstrVal = SysAllocString(L"$'$`");
                CHECK(re->lpVtbl->put_Pattern(re, pat) == S_OK);
                CHECK(re->lpVtbl->put_Global(re, VARIANT_TRUE) == S_OK);
                BSTR out = (BSTR)(uintptr_t)0x1;
                CHECK(re->lpVtbl->Replace(re, src, rep, &out) == S_OK && out != NULL && SysStringLen(out) == 99990000u);
                if (out) SysFreeString(out);
                SysFreeString(pat); SysFreeString(src); VariantClear(&rep);
                HeapFree(GetProcessHeap(), 0, big);
            }
            re->lpVtbl->Release(re);
        }
    }

    /* M1 & L3: WshShell::RegWrite omitted Type (VT_ERROR) -> REG_SZ (Win11 26100), unreadable Type -> E_INVALIDARG, RegDelete("HKCU\\") -> E_INVALIDARG */
    {
        IWshShell3_c *sh = NULL;
        CHECK(CoCreateInstance(&kAll59[14].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IWshShell3_, (void **)&sh) == S_OK && sh != NULL);
        if (sh) {
            BSTR rpath = SysAllocString(L"HKCU\\Software\\TitaniaTest486M1\\Num");
            BSTR rkey  = SysAllocString(L"HKCU\\Software\\TitaniaTest486M1\\");
            VARIANT val, omitted, out;
            VariantInit(&val); val.vt = VT_I4; val.lVal = 999;
            VariantInit(&omitted); omitted.vt = VT_ERROR; omitted.scode = DISP_E_PARAMNOTFOUND;
            CHECK(sh->lpVtbl->RegWrite(sh, rpath, &val, (VARIANT *)(uintptr_t)0x1234) == E_INVALIDARG);
            CHECK(sh->lpVtbl->RegWrite(sh, rpath, &val, &omitted) == S_OK);
            VariantInit(&out);
            CHECK(sh->lpVtbl->RegRead(sh, rpath, &out) == S_OK && out.vt == VT_BSTR && out.bstrVal && wcscmp(out.bstrVal, L"999") == 0);
            VariantClear(&out);
            CHECK(sh->lpVtbl->RegDelete(sh, rpath) == S_OK);
            CHECK(sh->lpVtbl->RegDelete(sh, rkey) == S_OK);
            BSTR root_hkcu = SysAllocString(L"HKCU\\");
            CHECK(sh->lpVtbl->RegDelete(sh, root_hkcu) == E_INVALIDARG);
            SysFreeString(root_hkcu); SysFreeString(rpath); SysFreeString(rkey);
            sh->lpVtbl->Release(sh);
        }
    }

    /* M2: File::put_Name and Folder::put_Name reject path traversal */
    {
        IFileSystem3_c *fso = NULL;
        CHECK(CoCreateInstance(&kAll59[5].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSystem3_, (void **)&fso) == S_OK && fso != NULL);
        if (fso) {
            IFolder_c *tmpfld = NULL;
            if (fso->lpVtbl->GetSpecialFolder(fso, 2, &tmpfld) == S_OK && tmpfld) {
                BSTR tmppath = NULL;
                if (tmpfld->lpVtbl->get_Path(tmpfld, &tmppath) == S_OK && tmppath) {
                    BSTR dnm = SysAllocString(L"tt_m2_486_dir");
                    BSTR dpath = NULL;
                    fso->lpVtbl->BuildPath(fso, tmppath, dnm, &dpath);
                    SysFreeString(dnm);
                    if (dpath) {
                        fso->lpVtbl->DeleteFolder(fso, dpath, VARIANT_TRUE);
                        IFolder_c *fld = NULL;
                        if (fso->lpVtbl->CreateFolder(fso, dpath, &fld) == S_OK && fld) {
                            BSTR bad1 = SysAllocString(L"..\\escape");
                            BSTR bad2 = SysAllocString(L"a/b");
                            BSTR bad3 = SysAllocString(L"C:bad");
                            BSTR bad4 = SysAllocString(L"..");
                            CHECK(fld->lpVtbl->put_Name(fld, bad1) == E_INVALIDARG);
                            CHECK(fld->lpVtbl->put_Name(fld, bad2) == E_INVALIDARG);
                            CHECK(fld->lpVtbl->put_Name(fld, bad3) == E_INVALIDARG);
                            CHECK(fld->lpVtbl->put_Name(fld, bad4) == E_INVALIDARG);

                            BSTR fnm = SysAllocString(L"f.txt"), fpath = NULL;
                            fso->lpVtbl->BuildPath(fso, dpath, fnm, &fpath);
                            SysFreeString(fnm);
                            if (fpath) {
                                ITextStream_c *ts = NULL;
                                if (fso->lpVtbl->CreateTextFile(fso, fpath, VARIANT_TRUE, VARIANT_FALSE, &ts) == S_OK && ts) {
                                    ts->lpVtbl->Close(ts);
                                    ts->lpVtbl->Release(ts);
                                }
                                IFile_c *file = NULL;
                                CHECK(fso->lpVtbl->GetFile(fso, fpath, (void **)&file) == S_OK && file != NULL);
                                if (file) {
                                    CHECK(file->lpVtbl->put_Name(file, bad1) == E_INVALIDARG);
                                    CHECK(file->lpVtbl->put_Name(file, bad2) == E_INVALIDARG);
                                    CHECK(file->lpVtbl->put_Name(file, bad3) == E_INVALIDARG);
                                    CHECK(file->lpVtbl->put_Name(file, bad4) == E_INVALIDARG);
                                    file->lpVtbl->Release(file);
                                }
                                fso->lpVtbl->DeleteFile(fso, fpath, VARIANT_TRUE);
                                SysFreeString(fpath);
                            }
                            SysFreeString(bad1); SysFreeString(bad2); SysFreeString(bad3); SysFreeString(bad4);
                            fld->lpVtbl->Release(fld);
                        }
                        fso->lpVtbl->DeleteFolder(fso, dpath, VARIANT_TRUE);
                        SysFreeString(dpath);
                    }
                    SysFreeString(tmppath);
                }
                tmpfld->lpVtbl->Release(tmpfld);
            }
            fso->lpVtbl->Release(fso);
        }
    }
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    test_all_59_clsids_and_dlls();
    test_dictionary();
    test_fso_and_textstream();
    test_wsh_shell_and_network();
    test_regexp();
    test_activescript_and_scriptcontrol();
    test_msxml_sax_and_ns();
    test_misc_classes();
    test_rev486_regressions();
    CoUninitialize();
    if (!fails) printf("P2_2_WEB_XML_SCRIPT_486 OK\n");
    return fails;
}
