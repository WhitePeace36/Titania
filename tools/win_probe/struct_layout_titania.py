#!/usr/bin/env python3
"""Titania-vs-MSVC struct layout extractor and diff oracle (x64 & x86).

Compiles small, no-link C++ probe translation units against Titania's real
include/*.h, src/*.h, and src/*.cpp files using Linux g++ with Titania's exact
Makefile CXXFLAGS (x86_64 and i386), reads sizeof/offsetof directly from a
custom `.tt_layout` ELF section in each object file, and diffs them against
the Windows 11 MSVC oracle TSVs (`struct_layout_win26100_{x64,x86}.tsv`).

Usage:
  python3 -I tools/win_probe/struct_layout_titania.py dump --arch x64 [-o out.tsv]
  python3 -I tools/win_probe/struct_layout_titania.py diff --arch x86 --msvc layout/struct_layout_win26100_x86.tsv
  python3 -I tools/win_probe/struct_layout_titania.py selftest
"""

import argparse
import concurrent.futures
import os
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SENTINEL_SIZEOF = 0xFFFFFFFF


@dataclass
class StructSpec:
    win_name: str
    titania_type: str
    fields: list  # list of 'name' or ('win_name', 'titania_expr')
    arch: str = "both"  # 'both', 'x64', 'x86'


@dataclass
class TuGroup:
    source: str  # repo-relative path included into probe TU
    specs: list  # list[StructSpec]
    preamble: str = ""  # optional extra includes/defines before `#include "<source>"`


@dataclass
class LayoutRow:
    win_name: str
    size: int
    fields: dict = field(default_factory=dict)  # win_field -> offset
    origin: str = ""  # e.g. src/mf.h:MFCLOCK_PROPERTIES_


# ---------------------------------------------------------------------------
# Titania struct manifest (headers + key .cpp files)
# ---------------------------------------------------------------------------

def _S(win_name, titania_type, fields, arch="both"):
    return StructSpec(win_name, titania_type, list(fields), arch)


TITANIA_PROBES = [
    TuGroup(
        "include/titania.h",
        [
            _S("UNICODE_STRING", "UNICODE_STRING", ["Length", "MaximumLength", "Buffer"]),
            _S("LIST_ENTRY", "LIST_ENTRY", ["Flink", "Blink"]),
            _S("EXCEPTION_RECORD", "EXCEPTION_RECORD",
               ["ExceptionCode", "ExceptionFlags", "ExceptionRecord", "ExceptionAddress",
                "NumberParameters", "ExceptionInformation"]),
            _S("EXCEPTION_POINTERS", "EXCEPTION_POINTERS", ["ExceptionRecord", "ContextRecord"]),
            _S("CONTEXT", "CONTEXT",
               ["P1Home", "ContextFlags", "MxCsr", "SegCs", "EFlags", "Dr0",
                "Rax", "Rcx", "Rdx", "Rbx", "Rsp", "Rbp", "Rsi", "Rdi",
                "R8", "R15", "Rip", "FltSave", "VectorRegister", "LastBranchToRip"],
               arch="x64"),
            _S("CONTEXT", "CONTEXT",
               ["ContextFlags", "Dr0", "FloatSave", "SegGs", "Edi", "Esi",
                "Ebx", "Edx", "Ecx", "Eax", "Ebp", "Eip", "SegCs", "EFlags",
                "Esp", "SegSs", "ExtendedRegisters"],
               arch="x86"),
            _S("FLOATING_SAVE_AREA", "FLOATING_SAVE_AREA",
               ["ControlWord", "StatusWord", "TagWord", "ErrorOffset", "ErrorSelector",
                "DataOffset", "DataSelector", "RegisterArea", "Cr0NpxState"],
               arch="x86"),
            _S("RUNTIME_FUNCTION", "RUNTIME_FUNCTION",
               ["BeginAddress", "EndAddress", "UnwindData"], arch="x64"),
            _S("DISPATCHER_CONTEXT", "DISPATCHER_CONTEXT",
               ["ControlPc", "ImageBase", "FunctionEntry", "EstablisherFrame",
                "TargetIp", "ContextRecord", "LanguageHandler", "HandlerData",
                "HistoryTable", "ScopeIndex"],
               arch="x64"),
            _S("PEB_LDR_DATA", "PEB_LDR_DATA", ["InMemoryOrderModuleList"]),
            _S("LDR_DATA_TABLE_ENTRY", "LDR_DATA_TABLE_ENTRY",
               ["InMemoryOrderLinks", "DllBase", "FullDllName", "TimeDateStamp"]),
            _S("RTL_USER_PROCESS_PARAMETERS", "RTL_USER_PROCESS_PARAMETERS",
               ["ImagePathName", "CommandLine"]),
        ],
    ),
    TuGroup(
        "include/user.h",
        [
            _S("POINT", "POINT", ["x", "y"]),
            _S("RECT", "RECT", ["left", "top", "right", "bottom"]),
            _S("SIZE", "SIZE", ["cx", "cy"]),
            _S("MSG", "MSG", ["hwnd", "message", "wParam", "lParam", "time", "pt"]),
        ],
        preamble='#include "titania.h"\n',
    ),
    TuGroup(
        "include/com.h",
        [
            _S("GUID", "GUID", [("Data1", "d1"), ("Data2", "d2"), ("Data3", "d3"), ("Data4", "d4")]),
            _S("PROPERTYKEY", "PROPERTYKEY", ["fmtid", "pid"]),
            _S("PROPVARIANT", "PROPVARIANT",
               ["vt", ("wReserved1", "r1"), ("wReserved2", "r2"), ("wReserved3", "r3"),
                "hVal", "dblVal", "pwszVal", "blob"]),
        ],
        preamble='#include "titania.h"\n',
    ),
    TuGroup(
        "include/oleauto.h",
        [
            _S("CY", "CY_", ["int64"]),
            _S("DECIMAL", "DECIMAL_", ["wReserved", "scale", "sign", "Hi32", "Lo64"]),
            _S("VARIANT", "VARIANT",
               ["vt", "wReserved1", "wReserved2", "wReserved3",
                "llVal", "dblVal", "bstrVal", "pdispVal", "parray"]),
            _S("SAFEARRAYBOUND", "SAFEARRAYBOUND", ["cElements", "lLbound"]),
            _S("SAFEARRAY", "SAFEARRAY",
               ["cDims", "fFeatures", "cbElements", "cLocks", "pvData", "rgsabound"]),
            _S("DISPPARAMS", "DISPPARAMS", ["rgvarg", "rgdispidNamedArgs", "cArgs", "cNamedArgs"]),
            _S("EXCEPINFO", "EXCEPINFO",
               ["wCode", "wReserved", "bstrSource", "bstrDescription", "bstrHelpFile",
                "dwHelpContext", "pvReserved", "pfnDeferredFillIn", "scode"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n',
    ),
    TuGroup(
        "include/ndr.h",
        [
            _S("RPC_VERSION", "RPC_VERSION_", [("MajorVersion", "major"), ("MinorVersion", "minor")]),
            _S("RPC_SYNTAX_IDENTIFIER", "RPC_SYNTAX_IDENTIFIER_",
               [("SyntaxGUID", "guid"), ("SyntaxVersion", "ver")]),
            _S("RPC_MESSAGE", "RPC_MESSAGE_",
               ["Handle", "DataRepresentation", "Buffer", "BufferLength", "ProcNum",
                "TransferSyntax", "RpcInterfaceInformation", "ReservedForRuntime",
                "ManagerEpv", "ImportContext", "RpcFlags"]),
            _S("RPC_DISPATCH_TABLE", "RPC_DISPATCH_TABLE_",
               ["DispatchTableCount", "DispatchTable", "Reserved"]),
            _S("MIDL_STUB_DESC", "MIDL_STUB_DESC_",
               ["RpcInterfaceInformation", "pfnAllocate", "pfnFree",
                ("IMPLICIT_HANDLE_INFO", "implicit_handle"),
                "apfnNdrRundownRoutines", "aGenericBindingRoutinePairs", "apfnExprEval",
                "aXmitQuintuple", "pFormatTypes", "fCheckBounds", "Version",
                "pMallocFreeStruct", "MIDLVersion", "CommFaultOffsets", "aUserMarshalQuadruple"]),
            _S("MIDL_STUB_MESSAGE", "MIDL_STUB_MESSAGE_",
               ["RpcMsg", "Buffer", "BufferStart", "BufferEnd", "BufferMark", "BufferLength",
                "MemorySize", "Memory", "IsClient", "Pad", "uFlags2", "ReuseBuffer",
                "StackTop", "StubDesc", "dwDestContext", "pvDestContext"]),
            _S("MIDL_SERVER_INFO", "MIDL_SERVER_INFO_",
               ["pStubDesc", "DispatchTable", "ProcString", "FmtStringOffset",
                "ThunkTable", "pTransferSyntax", "nCount", "pSyntaxInfo"]),
            _S("MIDL_STUBLESS_PROXY_INFO", "MIDL_STUBLESS_PROXY_INFO_",
               ["pStubDesc", "ProcFormatString", "FormatStringOffset",
                "pTransferSyntax", "nCount", "pSyntaxInfo"]),
            _S("MIDL_SYNTAX_INFO", "MIDL_SYNTAX_INFO_",
               ["TransferSyntax", "DispatchTable", "ProcString", "FmtStringOffset",
                "TypeString", "aUserMarshalQuadruple"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n',
    ),
    TuGroup(
        "include/http.h",
        [
            _S("SYSTEMTIME", "tt_systemtime",
               ["wYear", "wMonth", "wDayOfWeek", "wDay", "wHour", "wMinute", "wSecond", "wMilliseconds"]),
        ],
        preamble='#include "titania.h"\n',
    ),
    TuGroup(
        "src/file_internal.h",
        [
            _S("FILETIME", "FILETIME", ["dwLowDateTime", "dwHighDateTime"]),
            _S("OVERLAPPED", "OVERLAPPED",
               ["Internal", "InternalHigh", "Offset", "OffsetHigh", "Pointer", "hEvent"]),
            _S("IO_STATUS_BLOCK", "IO_STATUS_BLOCK_", ["Status", "Pointer", "Information"]),
        ],
        preamble='#include "titania.h"\n',
    ),
    TuGroup(
        "src/user32_internal.h",
        [
            _S("WNDCLASSEXW", "WNDCLASSEXW",
               ["cbSize", "style", "lpfnWndProc", "cbClsExtra", "cbWndExtra", "hInstance",
                "hIcon", "hCursor", "hbrBackground", "lpszMenuName", "lpszClassName", "hIconSm"]),
            _S("CREATESTRUCTW", "CREATESTRUCTW",
               ["lpCreateParams", "hInstance", "hMenu", "hwndParent", "cy", "cx",
                "y", "x", "style", "lpszName", "lpszClass", "dwExStyle"]),
            _S("WINDOWPOS", "WINDOWPOS", ["hwnd", "hwndInsertAfter", "x", "y", "cx", "cy", "flags"]),
            _S("MINMAXINFO", "MINMAXINFO",
               ["ptReserved", "ptMaxSize", "ptMaxPosition", "ptMinTrackSize", "ptMaxTrackSize"]),
            _S("NCCALCSIZE_PARAMS", "NCCALCSIZE_PARAMS_", ["rgrc", ("lppos", "lppos_")]),
            _S("COPYDATASTRUCT", "COPYDATASTRUCT_", ["dwData", "cbData", "lpData"]),
            _S("RAWINPUT", "RAWINPUT", [("header", "dwType"), ("data", "d")]),
        ],
        preamble='#include "titania.h"\n#include "user.h"\n',
    ),
    TuGroup(
        "src/ws2_32_internal.h",
        [
            _S("WSABUF", "WSABUF", ["len", "buf"]),
            _S("WSAMSG", "WSAMSG_", ["name", "namelen", "lpBuffers", "dwBufferCount", "Control", "dwFlags"]),
            _S("WSAPROTOCOL_INFOW", "WSAPROTOCOL_INFOW_",
               ["dwServiceFlags1", "dwProviderFlags", "ProviderId", "dwCatalogEntryId",
                "ProtocolChain", "iVersion", "iAddressFamily", "iMaxSockAddr", "iMinSockAddr",
                "iSocketType", "iProtocol", "iNetworkByteOrder", "iSecurityScheme",
                "dwMessageSize", "szProtocol"]),
            _S("TIMEVAL", "WS_TIMEVAL", ["tv_sec", "tv_usec"]),
            _S("HOSTENT", "ws_hostent", ["h_name", "h_aliases", "h_addrtype", "h_length", "h_addr_list"]),
        ],
        preamble='#include "titania.h"\n',
    ),
    TuGroup(
        "src/crypt_int.h",
        [
            _S("CRYPT_DATA_BLOB", "cr::BLOB", ["cbData", "pbData"]),
            _S("CRYPT_BIT_BLOB", "cr::BITBLOB", ["cbData", "pbData", "cUnusedBits"]),
            _S("CRYPT_ALGORITHM_IDENTIFIER", "cr::ALGID", ["pszObjId", "Parameters"]),
            _S("CERT_PUBLIC_KEY_INFO", "cr::SPKI", ["Algorithm", "PublicKey"]),
            _S("CERT_EXTENSION", "cr::EXT", ["pszObjId", "fCritical", "Value"]),
            _S("CERT_INFO", "cr::CERT_INFO",
               ["dwVersion", "SerialNumber", "SignatureAlgorithm", "Issuer",
                "NotBefore", "NotAfter", "Subject", "SubjectPublicKeyInfo",
                "IssuerUniqueId", "SubjectUniqueId", "cExtension", "rgExtension"]),
            _S("CERT_CONTEXT", "cr::CERT_CONTEXT",
               ["dwCertEncodingType", "pbCertEncoded", "cbCertEncoded", "pCertInfo", "hCertStore"]),
            _S("CRL_ENTRY", "cr::CRL_ENTRY", ["SerialNumber", "RevocationDate", "cExtension", "rgExtension"]),
            _S("CRL_INFO", "cr::CRL_INFO",
               ["dwVersion", "SignatureAlgorithm", "Issuer", "ThisUpdate", "NextUpdate",
                "cCRLEntry", "rgCRLEntry", "cExtension", "rgExtension"]),
            _S("CRL_CONTEXT", "cr::CRL_CONTEXT",
               ["dwCertEncodingType", "pbCrlEncoded", "cbCrlEncoded", "pCrlInfo", "hCertStore"]),
            _S("CTL_ENTRY", "cr::CTL_ENTRY", ["SubjectIdentifier", "cAttribute", "rgAttribute"]),
            _S("CTL_INFO", "cr::CTL_INFO",
               ["dwVersion", "SubjectUsage", "ListIdentifier", "SequenceNumber",
                "ThisUpdate", "NextUpdate", "SubjectAlgorithm", "cCTLEntry", "rgCTLEntry",
                "cExtension", "rgExtension"]),
            _S("CTL_CONTEXT", "cr::CTL_CONTEXT",
               ["dwMsgAndCertEncodingType", "pbCtlEncoded", "cbCtlEncoded", "pCtlInfo",
                "hCertStore", "hCryptMsg", "pbCtlContent", "cbCtlContent"]),
            _S("CRYPT_KEY_PROV_INFO", "cr::KEY_PROV_INFO",
               ["pwszContainerName", "pwszProvName", "dwProvType", "dwFlags",
                "cProvParam", "rgProvParam", "dwKeySpec"]),
        ],
        preamble='#include "titania.h"\n',
    ),
    TuGroup(
        "src/wasapi_com.h",
        [
            _S("WAVEFORMATEX", "tt_wasapi::WAVEFORMATEX",
               ["wFormatTag", "nChannels", "nSamplesPerSec", "nAvgBytesPerSec",
                "nBlockAlign", "wBitsPerSample", "cbSize"]),
            _S("WAVEFORMATEXTENSIBLE", "tt_wasapi::WAVEFORMATEXTENSIBLE",
               ["Format", ("Samples", "wValidBitsPerSample"), "dwChannelMask", "SubFormat"]),
            _S("AudioClientProperties", "tt_wasapi::AudioClientProperties",
               ["cbSize", "bIsOffload", "eCategory", "Options"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n',
    ),
    TuGroup(
        "src/ole32_storage.h",
        [
            _S("STATSTG", "tt_stg::STATSTG",
               ["pwcsName", "type", "cbSize", "mtime", "ctime", "atime",
                "grfMode", "grfLocksSupported", "clsid", "grfStateBits", "reserved"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n',
    ),
    TuGroup(
        "src/oaidl.h",
        [
            _S("TYPEDESC", "TYPEDESC", ["lptdesc", "vt"]),
            _S("ARRAYDESC", "ARRAYDESC", ["tdescElem", "cDims", "rgbounds"]),
            _S("IDLDESC", "IDLDESC", ["dwReserved", "wIDLFlags"]),
            _S("PARAMDESCEX", "PARAMDESCEX", ["cBytes", "varDefaultValue"]),
            _S("PARAMDESC", "PARAMDESC", ["pparamdescex", "wParamFlags"]),
            _S("ELEMDESC", "ELEMDESC", ["tdesc", "idldesc", "paramdesc"]),
            _S("TYPEATTR", "TYPEATTR",
               ["guid", "lcid", "dwReserved", "memidConstructor", "memidDestructor",
                "lpstrSchema", "cbSizeInstance", "typekind", "cFuncs", "cVars",
                "cImplTypes", "cbSizeVft", "cbAlignment", "wTypeFlags",
                "wMajorVerNum", "wMinorVerNum", "tdescAlias", "idldescType"]),
            _S("FUNCDESC", "FUNCDESC",
               ["memid", "lprgscode", "lprgelemdescParam", "funckind", "invkind",
                "callconv", "cParams", "cParamsOpt", "oVft", "cScodes",
                "elemdescFunc", "wFuncFlags"]),
            _S("VARDESC", "VARDESC",
               ["memid", "lpstrSchema", "oInst", "elemdescVar", "wVarFlags", "varkind"]),
            _S("TLIBATTR", "TLIBATTR",
               ["guid", "lcid", "syskind", "wMajorVerNum", "wMinorVerNum", "wLibFlags"]),
            _S("CUSTDATAITEM", "CUSTDATAITEM", ["guid", "varValue"]),
            _S("CUSTDATA", "CUSTDATA", ["cCustData", "prgCustData"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n#include "oleauto.h"\n',
    ),
    TuGroup(
        "src/com_moniker.h",
        [
            _S("BIND_OPTS3", "ttcom::BIND_OPTS3",
               ["cbStruct", "grfFlags", "grfMode", "dwTickCountDeadline",
                "dwTrackFlags", "dwClassContext", "locale", "pServerInfo", "hwnd"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n',
    ),
    TuGroup(
        "src/wic.h",
        [
            _S("WICRect", "WICRect", ["X", "Y", "Width", "Height"]),
            _S("WICBitmapPattern", "WICBitmapPattern", ["Position", "Length", "Pattern", "Mask", "EndOfStream"]),
            _S("PROPBAG2", "PROPBAG2_", ["dwType", "vt", "cfType", "dwHint", "pstrName", "clsid"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n',
    ),
    TuGroup(
        "src/mf.h",
        [
            _S("MFCLOCK_PROPERTIES", "MFCLOCK_PROPERTIES_",
               ["qwCorrelationRate", "guidClockId", "dwClockFlags",
                "qwClockFrequency", "dwClockTolerance", "dwClockJitter"]),
            _S("MFT_INPUT_STREAM_INFO", "MFT_INPUT_STREAM_INFO_",
               ["hnsMaxLatency", "dwFlags", "cbSize", "cbMaxLookahead", "cbAlignment"]),
            _S("MFT_OUTPUT_STREAM_INFO", "MFT_OUTPUT_STREAM_INFO_", ["dwFlags", "cbSize", "cbAlignment"]),
            _S("MFT_OUTPUT_DATA_BUFFER", "MFT_OUTPUT_DATA_BUFFER_",
               ["dwStreamID", "pSample", "dwStatus", "pEvents"]),
            _S("BITMAPINFOHEADER", "BITMAPINFOHEADER_",
               ["biSize", "biWidth", "biHeight", "biPlanes", "biBitCount", "biCompression",
                "biSizeImage", "biXPelsPerMeter", "biYPelsPerMeter", "biClrUsed", "biClrImportant"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n',
    ),
    TuGroup(
        "src/dshow.h",
        [
            _S("AM_MEDIA_TYPE", "AM_MEDIA_TYPE",
               ["majortype", "subtype", "bFixedSizeSamples", "bTemporalCompression",
                "lSampleSize", "formattype", "pUnk", "cbFormat", "pbFormat"]),
            _S("VIDEOINFOHEADER", "VIDEOINFOHEADER_",
               ["rcSource", "rcTarget", "dwBitRate", "dwBitErrorRate", "AvgTimePerFrame", "bmiHeader"]),
            _S("ALLOCATOR_PROPERTIES", "ALLOCATOR_PROPERTIES",
               ["cBuffers", "cbBuffer", "cbAlign", "cbPrefix"]),
            _S("FILTER_INFO", "FILTER_INFO", ["achName", "pGraph"]),
            _S("PIN_INFO", "PIN_INFO", ["pFilter", "dir", "achName"]),
            _S("AM_SAMPLE2_PROPERTIES", "AM_SAMPLE2_PROPERTIES",
               ["cbData", "dwTypeSpecificFlags", "dwSampleFlags", "lActual",
                "tStart", "tStop", "dwStreamId", "pMediaType", "pbBuffer", "cbBuffer"]),
            _S("WAVEFORMATEX", "WAVEFORMATEX_DS",
               ["wFormatTag", "nChannels", "nSamplesPerSec", "nAvgBytesPerSec",
                "nBlockAlign", "wBitsPerSample", "cbSize"]),
            _S("WNDCLASSW", "ds::WNDCLASSW_",
               ["style", ("lpfnWndProc", "proc"), ("cbClsExtra", "cls"), ("cbWndExtra", "wnd"),
                ("hInstance", "inst"), ("hIcon", "icon"), ("hCursor", "cursor"),
                ("hbrBackground", "bg"), ("lpszMenuName", "menu"), ("lpszClassName", "name")]),
            _S("PAINTSTRUCT", "ds::PAINTSTRUCT_",
               ["hdc", ("fErase", "erase"), ("rcPaint", "rc"),
                ("fRestore", "restore"), ("fIncUpdate", "incupdate"), ("rgbReserved", "reserved")]),
        ],
        preamble='#include "titania.h"\n#include "user.h"\n#include "com.h"\n',
    ),
    TuGroup(
        "src/d2d1.h",
        [
            _S("D2D1_COLOR_F", "d2d::D2D1_COLOR_F", ["r", "g", "b", "a"]),
            _S("D2D1_POINT_2F", "d2d::D2D1_POINT_2F", ["x", "y"]),
            _S("D2D1_RECT_F", "d2d::D2D1_RECT_F", ["left", "top", "right", "bottom"]),
            _S("D2D1_SIZE_F", "d2d::D2D1_SIZE_F", ["width", "height"]),
            _S("D2D1_MATRIX_3X2_F", "d2d::D2D1_MATRIX_3X2_F", ["_11", "_12", "_21", "_22", "_31", "_32"]),
            _S("D2D1_PIXEL_FORMAT", "d2d::D2D1_PIXEL_FORMAT", ["format", "alphaMode"]),
            _S("D2D1_RENDER_TARGET_PROPERTIES", "d2d::D2D1_RENDER_TARGET_PROPERTIES",
               ["type", "pixelFormat", "dpiX", "dpiY", "usage", "minLevel"]),
            _S("D2D1_HWND_RENDER_TARGET_PROPERTIES", "d2d::D2D1_HWND_RENDER_TARGET_PROPERTIES",
               ["hwnd", "pixelSize", "presentOptions"]),
            _S("D2D1_BITMAP_PROPERTIES", "d2d::D2D1_BITMAP_PROPERTIES", ["pixelFormat", "dpiX", "dpiY"]),
            _S("D2D1_BITMAP_PROPERTIES1", "d2d::D2D1_BITMAP_PROPERTIES1",
               ["pixelFormat", "dpiX", "dpiY", "bitmapOptions", "colorContext"]),
            _S("D2D1_BRUSH_PROPERTIES", "d2d::D2D1_BRUSH_PROPERTIES", ["opacity", "transform"]),
            _S("D2D1_STROKE_STYLE_PROPERTIES", "d2d::D2D1_STROKE_STYLE_PROPERTIES",
               ["startCap", "endCap", "dashCap", "lineJoin", "miterLimit", "dashStyle", "dashOffset"]),
            _S("D2D1_DRAWING_STATE_DESCRIPTION", "d2d::D2D1_DRAWING_STATE_DESCRIPTION",
               ["antialiasMode", "textAntialiasMode", "tag1", "tag2", "transform"]),
            _S("D2D1_LAYER_PARAMETERS", "d2d::D2D1_LAYER_PARAMETERS",
               ["contentBounds", "geometricMask", "maskAntialiasMode", "maskTransform",
                "opacity", "opacityBrush", "layerOptions"]),
            _S("D2D1_ELLIPSE", "d2d::D2D1_ELLIPSE", ["point", "radiusX", "radiusY"]),
            _S("D2D1_ROUNDED_RECT", "d2d::D2D1_ROUNDED_RECT", ["rect", "radiusX", "radiusY"]),
            _S("D2D1_BEZIER_SEGMENT", "d2d::D2D1_BEZIER_SEGMENT", ["point1", "point2", "point3"]),
            _S("D2D1_ARC_SEGMENT", "d2d::D2D1_ARC_SEGMENT",
               ["point", "size", "rotationAngle", "sweepDirection", "arcSize"]),
            _S("D2D1_GRADIENT_STOP", "d2d::D2D1_GRADIENT_STOP", ["position", "color"]),
            _S("DWRITE_GLYPH_RUN", "d2d::DWRITE_GLYPH_RUN",
               ["fontFace", "fontEmSize", "glyphCount", "glyphIndices", "glyphAdvances",
                "glyphOffsets", "isSideways", "bidiLevel"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n',
    ),
    TuGroup(
        "src/dwrite.h",
        [
            _S("DWRITE_FONT_METRICS", "DWRITE_FONT_METRICS_",
               ["designUnitsPerEm", "ascent", "descent", "lineGap", "capHeight",
                "xHeight", "underlinePosition", "underlineThickness",
                "strikethroughPosition", "strikethroughThickness"]),
            _S("DWRITE_GLYPH_METRICS", "DWRITE_GLYPH_METRICS_",
               ["leftSideBearing", "advanceWidth", "rightSideBearing",
                "topSideBearing", "advanceHeight", "bottomSideBearing", "verticalOriginY"]),
            _S("DWRITE_GLYPH_OFFSET", "DWRITE_GLYPH_OFFSET_", ["advanceOffset", "ascenderOffset"]),
            _S("DWRITE_GLYPH_RUN", "DWRITE_GLYPH_RUN_",
               ["fontFace", "fontEmSize", "glyphCount", "glyphIndices", "glyphAdvances",
                "glyphOffsets", "isSideways", "bidiLevel"]),
            _S("DWRITE_GLYPH_RUN_DESCRIPTION", "DWRITE_GLYPH_RUN_DESCRIPTION_",
               ["localeName", "string", "stringLength", "clusterMap", "textPosition"]),
            _S("DWRITE_TEXT_METRICS", "DWRITE_TEXT_METRICS_",
               ["left", "top", "width", "widthIncludingTrailingWhitespace",
                "height", "layoutWidth", "layoutHeight", "maxBidiReorderingDepth", "lineCount"]),
            _S("DWRITE_LINE_METRICS", "DWRITE_LINE_METRICS_",
               ["length", "trailingWhitespaceLength", "newlineLength", "height", "baseline", "isTrimmed"]),
            _S("DWRITE_CLUSTER_METRICS", "DWRITE_CLUSTER_METRICS_", ["width", "length"]),
            _S("DWRITE_HIT_TEST_METRICS", "DWRITE_HIT_TEST_METRICS_",
               ["textPosition", "length", "left", "top", "width", "height",
                "bidiLevel", "isText", "isTrimmed"]),
            _S("DWRITE_OVERHANG_METRICS", "DWRITE_OVERHANG_METRICS_", ["left", "top", "right", "bottom"]),
            _S("DWRITE_TRIMMING", "DWRITE_TRIMMING_", ["granularity", "delimiter", "delimiterCount"]),
            _S("DWRITE_UNDERLINE", "DWRITE_UNDERLINE_",
               ["width", "thickness", "offset", "runHeight", "readingDirection",
                "flowDirection", "localeName", "measuringMode"]),
            _S("DWRITE_STRIKETHROUGH", "DWRITE_STRIKETHROUGH_",
               ["width", "thickness", "offset", "readingDirection",
                "flowDirection", "localeName", "measuringMode"]),
            _S("DWRITE_MATRIX", "DWRITE_MATRIX_", ["m11", "m12", "m21", "m22", "dx", "dy"]),
            _S("DWRITE_TEXT_RANGE", "DWRITE_TEXT_RANGE_", ["startPosition", "length"]),
            _S("LOGFONTW", "LOGFONTW_",
               ["lfHeight", "lfWidth", "lfEscapement", "lfOrientation", "lfWeight",
                "lfItalic", "lfUnderline", "lfStrikeOut", "lfCharSet", "lfOutPrecision",
                "lfClipPrecision", "lfQuality", "lfPitchAndFamily", "lfFaceName"]),
            _S("FONTSIGNATURE", "FONTSIGNATURE_", ["fsUsb", "fsCsb"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n',
    ),
    TuGroup(
        "src/ui.h",
        [
            _S("PAINTSTRUCT", "tt_ui::PAINTSTRUCT_",
               ["hdc", "fErase", "rcPaint", "fRestore", "fIncUpdate", "rgbReserved"]),
            _S("SCROLLINFO", "tt_ui::SCROLLINFO_",
               ["cbSize", "fMask", "nMin", "nMax", "nPage", "nPos", "nTrackPos"]),
            _S("TEXTMETRICW", "tt_ui::TEXTMETRICW_",
               ["tmHeight", "tmAscent", "tmDescent", "tmInternalLeading", "tmExternalLeading",
                "tmAveCharWidth", "tmMaxCharWidth", "tmWeight", "tmOverhang",
                "tmDigitizedAspectX", "tmDigitizedAspectY", "tmFirstChar", "tmLastChar",
                "tmDefaultChar", "tmBreakChar", "tmItalic", "tmUnderlined",
                "tmStruckOut", "tmPitchAndFamily", "tmCharSet"]),
            _S("NMHDR", "tt_ui::NMHDR_", ["hwndFrom", "idFrom", "code"]),
            _S("CREATESTRUCTW", "tt_ui::CREATESTRUCTW_",
               [("lpCreateParams", "params"), ("hInstance", "inst"), ("hMenu", "menu"),
                ("hwndParent", "parent"), "cy", "cx", "y", "x", "style",
                ("lpszName", "name"), ("lpszClass", "cls"), ("dwExStyle", "exstyle")]),
        ],
        preamble='#include "titania.h"\n#include "user.h"\n',
    ),
    TuGroup(
        "src/shell32_ns.h",
        [
            _S("STRRET", "STRRET_s32", ["uType", "pOleStr", "uOffset", "cStr"]),
            _S("FORMATETC", "FORMATETC_s32", ["cfFormat", "ptd", "dwAspect", "lindex", "tymed"]),
            _S("STGMEDIUM", "STGMEDIUM_s32", ["tymed", "hGlobal", "pUnkForRelease"]),
            _S("WIN32_FIND_DATAW", "WIN32_FIND_DATAW_s32",
               ["dwFileAttributes", "ftCreationTime", "ftLastAccessTime", "ftLastWriteTime",
                "nFileSizeHigh", "nFileSizeLow", "dwReserved0", "dwReserved1",
                "cFileName", "cAlternateFileName"]),
            _S("WIN32_FIND_DATAA", "WIN32_FIND_DATAA_s32",
               ["dwFileAttributes", "ftCreationTime", "ftLastAccessTime", "ftLastWriteTime",
                "nFileSizeHigh", "nFileSizeLow", "dwReserved0", "dwReserved1",
                "cFileName", "cAlternateFileName"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n',
    ),
    TuGroup(
        "src/dsound_internal.h",
        [
            _S("DSBUFFERDESC", "tt_ds::DSBUFFERDESC",
               ["dwSize", "dwFlags", "dwBufferBytes", "dwReserved", "lpwfxFormat", "guid3DAlgorithm"]),
            _S("DSCAPS", "tt_ds::DSCAPS",
               ["dwSize", "dwFlags", "dwMinSecondarySampleRate", "dwMaxSecondarySampleRate",
                "dwPrimaryBuffers", "dwMaxHwMixingAllBuffers", "dwTotalHwMemBytes", "dwFreeHwMemBytes"]),
            _S("DSBCAPS", "tt_ds::DSBCAPS",
               ["dwSize", "dwFlags", "dwBufferBytes", "dwUnlockTransferRate", "dwPlayCpuOverhead"]),
        ],
        preamble='#include "titania.h"\n#include "com.h"\n',
    ),
    # Key src/*.cpp translation units defining Win32/NT/WS2/Shell/ComCtl/Media structs locally
    TuGroup(
        "src/file.cpp",
        [
            _S("BY_HANDLE_FILE_INFORMATION", "BY_HANDLE_FILE_INFORMATION",
               ["dwFileAttributes", "ftCreationTime", "ftLastAccessTime", "ftLastWriteTime",
                "dwVolumeSerialNumber", "nFileSizeHigh", "nFileSizeLow",
                "nNumberOfLinks", "nFileIndexHigh", "nFileIndexLow"]),
        ],
    ),
    TuGroup(
        "src/file_path.cpp",
        [
            _S("WIN32_FIND_DATAW", "WIN32_FIND_DATAW",
               ["dwFileAttributes", "ftCreationTime", "ftLastAccessTime", "ftLastWriteTime",
                "nFileSizeHigh", "nFileSizeLow", "dwReserved0", "dwReserved1",
                "cFileName", "cAlternateFileName"]),
            _S("WIN32_FIND_DATAA", "WIN32_FIND_DATAA",
               ["dwFileAttributes", "ftCreationTime", "ftLastAccessTime", "ftLastWriteTime",
                "nFileSizeHigh", "nFileSizeLow", "dwReserved0", "dwReserved1",
                "cFileName", "cAlternateFileName"]),
            _S("WIN32_FILE_ATTRIBUTE_DATA", "WIN32_FILE_ATTRIBUTE_DATA",
               ["dwFileAttributes", "ftCreationTime", "ftLastAccessTime", "ftLastWriteTime",
                "nFileSizeHigh", "nFileSizeLow"]),
        ],
    ),
    TuGroup(
        "src/kernel32_vm.cpp",
        [
            _S("MEMORY_BASIC_INFORMATION", "MEMORY_BASIC_INFORMATION",
               ["BaseAddress", "AllocationBase", "AllocationProtect", "PartitionId",
                "RegionSize", "State", "Protect", "Type"], arch="x64"),
            _S("MEMORY_BASIC_INFORMATION", "MEMORY_BASIC_INFORMATION",
               ["BaseAddress", "AllocationBase", "AllocationProtect",
                "RegionSize", "State", "Protect", "Type"], arch="x86"),
        ],
    ),
    TuGroup(
        "src/kernel32_sysinfo.cpp",
        [
            _S("SYSTEM_INFO", "SYSTEM_INFO",
               ["wProcessorArchitecture", "dwPageSize", "lpMinimumApplicationAddress",
                "lpMaximumApplicationAddress", "dwActiveProcessorMask", "dwNumberOfProcessors",
                "dwProcessorType", "dwAllocationGranularity", "wProcessorLevel", "wProcessorRevision"]),
            _S("OSVERSIONINFOEXW", "OSVERSIONINFOEXW",
               ["dwOSVersionInfoSize", "dwMajorVersion", "dwMinorVersion", "dwBuildNumber",
                "dwPlatformId", "szCSDVersion", "wSuiteMask", "wProductType", "wReserved"]),
        ],
    ),
    TuGroup(
        "src/kernel32_heap.cpp",
        [
            _S("MEMORYSTATUSEX", "MEMORYSTATUSEX",
               ["dwLength", "dwMemoryLoad", "ullTotalPhys", "ullAvailPhys", "ullTotalPageFile",
                "ullAvailPageFile", "ullTotalVirtual", "ullAvailVirtual", "ullAvailExtendedVirtual"]),
        ],
    ),
    TuGroup(
        "src/kernel32_ext.cpp",
        [
            _S("TIME_ZONE_INFORMATION", "TIME_ZONE_INFORMATION_",
               ["Bias", "StandardName", "StandardDate", "StandardBias",
                "DaylightName", "DaylightDate", "DaylightBias"]),
            _S("PROCESSOR_NUMBER", "PROCESSOR_NUMBER_", ["Group", "Number", "Reserved"]),
            _S("GROUP_AFFINITY", "GROUP_AFFINITY_", ["Mask", "Group", "Reserved"]),
            _S("PROCESSENTRY32W", "PROCESSENTRY32W_",
               ["dwSize", "cntUsage", "th32ProcessID", "th32DefaultHeapID", "th32ModuleID",
                "cntThreads", "th32ParentProcessID", "pcPriClassBase", "dwFlags", "szExeFile"]),
            _S("MODULEENTRY32W", "MODULEENTRY32W_",
               ["dwSize", "th32ModuleID", "th32ProcessID", "GlblcntUsage", "ProccntUsage",
                "modBaseAddr", "modBaseSize", "hModule", "szModule", "szExePath"]),
            _S("THREADENTRY32", "THREADENTRY32_",
               ["dwSize", "cntUsage", "th32ThreadID", "th32OwnerProcessID",
                "tpBasePri", "tpDeltaPri", "dwFlags"]),
            _S("HEAPLIST32", "HEAPLIST32_", ["dwSize", "th32ProcessID", "th32HeapID", "dwFlags"]),
        ],
    ),
    TuGroup(
        "src/user32_display.cpp",
        [
            _S("DEVMODEW", "DEVMODEW",
               ["dmDeviceName", "dmSpecVersion", "dmDriverVersion", "dmSize", "dmDriverExtra",
                "dmFields", "dmColor", "dmDuplex", "dmYResolution", "dmTTOption", "dmCollate",
                "dmFormName", "dmLogPixels", "dmBitsPerPel", "dmPelsWidth", "dmPelsHeight",
                "dmDisplayFlags", "dmDisplayFrequency"]),
            _S("DEVMODEA", "DEVMODEA",
               ["dmDeviceName", "dmSpecVersion", "dmDriverVersion", "dmSize", "dmDriverExtra",
                "dmFields", "dmColor", "dmFormName", "dmLogPixels", "dmBitsPerPel",
                "dmPelsWidth", "dmPelsHeight", "dmDisplayFlags", "dmDisplayFrequency"]),
            _S("MONITORINFOEXW", "MONITORINFOEXW", ["cbSize", "rcMonitor", "rcWork", "dwFlags", "szDevice"]),
            _S("MONITORINFOEXA", "MONITORINFOEXA", ["cbSize", "rcMonitor", "rcWork", "dwFlags", "szDevice"]),
            _S("DISPLAY_DEVICEW", "DISPLAY_DEVICEW",
               ["cb", "DeviceName", "DeviceString", "StateFlags", "DeviceID", "DeviceKey"]),
            _S("LOGFONTW", "LOGFONTW",
               ["lfHeight", "lfWidth", "lfEscapement", "lfOrientation", "lfWeight",
                "lfItalic", "lfUnderline", "lfStrikeOut", "lfCharSet", "lfOutPrecision",
                "lfClipPrecision", "lfQuality", "lfPitchAndFamily", "lfFaceName"]),
        ],
    ),
    TuGroup(
        "src/user32_rawinput.cpp",
        [
            _S("MOUSEINPUT", "MOUSEINPUT_", ["dx", "dy", "mouseData", "dwFlags", "time", "dwExtraInfo"]),
            _S("KEYBDINPUT", "KEYBDINPUT_", ["wVk", "wScan", "dwFlags", "time", "dwExtraInfo"]),
            _S("INPUT", "INPUT_", ["type", "mi", "ki"]),
            _S("RAWINPUTDEVICE", "RAWINPUTDEVICE", ["usUsagePage", "usUsage", "dwFlags", "hwndTarget"]),
            _S("RAWINPUTDEVICELIST", "RAWINPUTDEVICELIST", ["hDevice", "dwType"]),
            _S("TRACKMOUSEEVENT", "TRACKMOUSEEVENT_", ["cbSize", "dwFlags", "hwndTrack", "dwHoverTime"]),
        ],
    ),
    TuGroup(
        "src/user32_hooks.cpp",
        [
            _S("KBDLLHOOKSTRUCT", "KBDLLHOOKSTRUCT_", ["vkCode", "scanCode", "flags", "time", "dwExtraInfo"]),
            _S("MSLLHOOKSTRUCT", "MSLLHOOKSTRUCT_", ["pt", "mouseData", "flags", "time", "dwExtraInfo"]),
            _S("CWPSTRUCT", "CWPSTRUCT_", ["lParam", "wParam", "message", "hwnd"]),
            _S("CWPRETSTRUCT", "CWPRETSTRUCT_", ["lResult", "lParam", "wParam", "message", "hwnd"]),
            _S("CBT_CREATEWNDW", "CBT_CREATEWND_", ["lpcs", "hwndInsertAfter"]),
        ],
    ),
    TuGroup(
        "src/user32_geom.cpp",
        [
            _S("WINDOWPLACEMENT", "WINDOWPLACEMENT_",
               ["length", "flags", "showCmd", "ptMinPosition", "ptMaxPosition", "rcNormalPosition"]),
            _S("FLASHWINFO", "FLASHWINFO_", ["cbSize", "hwnd", "dwFlags", "uCount", "dwTimeout"]),
        ],
    ),
    TuGroup(
        "src/listview.cpp",
        [
            _S("LVITEMW", "LVITEMW_",
               ["mask", "iItem", "iSubItem", "state", "stateMask", "pszText", "cchTextMax",
                "iImage", "lParam", "iIndent", "iGroupId", "cColumns", "puColumns", "piColFmt", "iGroup"]),
            _S("LVCOLUMNW", "LVCOLUMNW_",
               ["mask", "fmt", "cx", "pszText", "cchTextMax", "iSubItem", "iImage", "iOrder"]),
            _S("HDITEMW", "HDITEMW_",
               ["mask", "cxy", "pszText", "hbm", "cchTextMax", "fmt", "lParam",
                "iImage", "iOrder", "type", "pvFilter", "state"]),
            _S("NMLISTVIEW", "NMLISTVIEW_",
               ["hdr", "iItem", "iSubItem", "uNewState", "uOldState", "uChanged", "ptAction", "lParam"]),
            _S("NMCUSTOMDRAW", "NMCUSTOMDRAW_",
               ["hdr", "dwDrawStage", "hdc", "rc", "dwItemSpec", "uItemState", "lItemlParam"]),
        ],
    ),
    TuGroup(
        "src/treeview.cpp",
        [
            _S("TVITEMW", "TVITEMW_",
               ["mask", "hItem", "state", "stateMask", "pszText", "cchTextMax",
                "iImage", "iSelectedImage", "cChildren", "lParam"]),
            _S("TVINSERTSTRUCTW", "TVINSERTSTRUCTW_", ["hParent", "hInsertAfter", "item"]),
            _S("NMTREEVIEWW", "NMTREEVIEW_", ["hdr", "action", "itemOld", "itemNew", "ptDrag"]),
        ],
    ),
    TuGroup(
        "src/tab.cpp",
        [
            _S("TCITEMW", "TCITEM_",
               ["mask", "dwState", "dwStateMask", "pszText", "cchTextMax", "iImage", "lParam"]),
            _S("TTTOOLINFOW", "TTTOOLINFOW_",
               ["cbSize", "uFlags", "hwnd", "uId", "rect", "hinst", "lpszText", "lParam", "lpReserved"]),
        ],
    ),
    TuGroup(
        "src/comdlg.cpp",
        [
            _S("OPENFILENAMEW", "OFN",
               ["lStructSize", "hwndOwner", "hInstance", "lpstrFilter", "lpstrCustomFilter",
                "nMaxCustFilter", "nFilterIndex", "lpstrFile", "nMaxFile", "lpstrFileTitle",
                "nMaxFileTitle", "lpstrInitialDir", "lpstrTitle", "Flags", "nFileOffset",
                "nFileExtension", "lpstrDefExt", "lCustData", "lpfnHook", "lpTemplateName",
                "pvReserved", "dwReserved", "FlagsEx"]),
        ],
    ),
    TuGroup(
        "src/comdlg_extra.cpp",
        [
            _S("CHOOSEFONTW", "CHOOSEFONT_",
               ["lStructSize", "hwndOwner", "hDC", "lpLogFont", "iPointSize", "Flags",
                "rgbColors", "lCustData", "lpfnHook", "lpTemplateName", "hInstance",
                "lpszStyle", "nFontType", "nSizeMin", "nSizeMax"]),
            _S("CHOOSECOLORW", "CHOOSECOLOR_",
               ["lStructSize", "hwndOwner", "hInstance", "rgbResult", "lpCustColors",
                "Flags", "lCustData", "lpfnHook", "lpTemplateName"]),
            _S("LOGFONTW", "LOGFONTW_",
               ["lfHeight", "lfWidth", "lfEscapement", "lfOrientation", "lfWeight",
                "lfItalic", "lfUnderline", "lfStrikeOut", "lfCharSet", "lfOutPrecision",
                "lfClipPrecision", "lfQuality", "lfPitchAndFamily", "lfFaceName"]),
            _S("LOGFONTA", "LOGFONTA_",
               ["lfHeight", "lfWidth", "lfEscapement", "lfOrientation", "lfWeight",
                "lfItalic", "lfUnderline", "lfStrikeOut", "lfCharSet", "lfOutPrecision",
                "lfClipPrecision", "lfQuality", "lfPitchAndFamily", "lfFaceName"]),
        ],
    ),
    TuGroup(
        "src/richedit.cpp",
        [
            _S("CHARFORMATA", "CHARFORMATA_",
               ["cbSize", "dwMask", "dwEffects", "yHeight", "yOffset", "crTextColor",
                "bCharSet", "bPitchAndFamily", ("szFaceName", "face")]),
            _S("CHARFORMATW", "CHARFORMATW_",
               ["cbSize", "dwMask", "dwEffects", "yHeight", "yOffset", "crTextColor",
                "bCharSet", "bPitchAndFamily", ("szFaceName", "face")]),
            _S("CHARFORMAT2A", "CHARFORMAT2A_",
               ["cbSize", "dwMask", "dwEffects", "yHeight", ("szFaceName", "face"),
                "wWeight", "sSpacing", "crBackColor", "lcid", "sStyle", "wKerning", "bUnderlineType"]),
            _S("CHARFORMAT2W", "CHARFORMAT2W_",
               ["cbSize", "dwMask", "dwEffects", "yHeight", ("szFaceName", "face"),
                "wWeight", "sSpacing", "crBackColor", "lcid", "sStyle", "wKerning", "bUnderlineType"]),
            _S("PARAFORMAT2", "PARAFORMAT2_",
               ["cbSize", "dwMask", "wNumbering", "dxStartIndent", "cTabCount", "rgxTabs",
                "dySpaceBefore", "dySpaceAfter", "dyLineSpacing", "sStyle", "bLineSpacingRule",
                "wShadingWeight", "wShadingStyle", "wNumberingStart", "wBorderWidth"]),
        ],
    ),
    TuGroup(
        "src/shell32_menu.cpp",
        [
            _S("SHELLEXECUTEINFOW", "SHELLEXECUTEINFOW_",
               ["cbSize", "fMask", "hwnd", "lpVerb", "lpFile", "lpParameters", "lpDirectory",
                "nShow", "hInstApp", "lpIDList", "lpClass", "hkeyClass", "dwHotKey", "hIcon", "hProcess"]),
            _S("SHFILEOPSTRUCTW", "SHFILEOPSTRUCTW_",
               ["hwnd", "wFunc", "pFrom", "pTo", "fFlags", "fAnyOperationsAborted",
                "hNameMappings", "lpszProgressTitle"]),
        ],
    ),
    TuGroup(
        "src/shell_ext.cpp",
        [
            _S("APPBARDATA", "APPBARDATA_", ["cbSize", "hWnd", "uCallbackMessage", "uEdge", "rc", "lParam"]),
            _S("DTTOPTS", "DTTOPTS_",
               ["dwSize", "dwFlags", "crText", "crBorder", "crShadow", "iTextShadowType",
                "ptShadowOffset", "iBorderSize", "iFontPropId", "iColorPropId", "iStateId",
                "fApplyOverlay", "iGlowSize", "pfnDrawTextCallback", "lParam"]),
        ],
    ),
    TuGroup(
        "src/shfileinfo.cpp",
        [
            _S("SHFILEINFOW", "SHFILEINFOW_",
               ["hIcon", "iIcon", "dwAttributes", "szDisplayName", "szTypeName"]),
        ],
    ),
    TuGroup(
        "src/ws2_32.cpp",
        [
            _S("WSADATA", "WS_WSADATA",
               ["wVersion", "wHighVersion", "iMaxSockets", "iMaxUdpDg",
                "lpVendorInfo", "szDescription", "szSystemStatus"]),
        ],
    ),
    TuGroup(
        "src/ws2_32_dns.cpp",
        [
            _S("ADDRINFOA", "ws_addrinfo",
               ["ai_flags", "ai_family", "ai_socktype", "ai_protocol",
                "ai_addrlen", "ai_canonname", "ai_addr", "ai_next"]),
            _S("ADDRINFOW", "ws_addrinfow",
               ["ai_flags", "ai_family", "ai_socktype", "ai_protocol",
                "ai_addrlen", "ai_canonname", "ai_addr", "ai_next"]),
            _S("ADDRINFOEXW", "ws_addrinfoexw",
               ["ai_flags", "ai_family", "ai_socktype", "ai_protocol",
                "ai_addrlen", "ai_canonname", "ai_addr", "ai_blob", "ai_bloblen",
                "ai_provider", "ai_next"]),
            _S("SERVENT", "ws_servent", ["s_name", "s_aliases", "s_port", "s_proto"]),
            _S("PROTOENT", "ws_protoent", ["p_name", "p_aliases", "p_proto"]),
        ],
    ),
    TuGroup(
        "src/ws2_32_ext.cpp",
        [
            _S("WSANETWORKEVENTS", "WSANETWORKEVENTS_", ["lNetworkEvents", "iErrorCode"]),
            _S("TRANSMIT_FILE_BUFFERS", "WS_TRANSMIT_FILE_BUFFERS", ["Head", "HeadLength", "Tail", "TailLength"]),
            _S("OVERLAPPED_ENTRY", "OverlappedEntry_",
               [("lpCompletionKey", "completion_key"), ("lpOverlapped", "overlapped"),
                ("Internal", "internal"), ("dwNumberOfBytesTransferred", "bytes_transferred")]),
        ],
    ),
    TuGroup(
        "src/schannel.cpp",
        [
            _S("SecBuffer", "SecBuffer", ["cbBuffer", "BufferType", "pvBuffer"]),
            _S("SecBufferDesc", "SecBufferDesc", ["ulVersion", "cBuffers", "pBuffers"]),
            _S("SecPkgInfoW", "SecPkgInfoW",
               ["fCapabilities", "wVersion", "wRPCID", "cbMaxToken", "Name", "Comment"]),
            _S("SecPkgInfoA", "SecPkgInfoA",
               ["fCapabilities", "wVersion", "wRPCID", "cbMaxToken", "Name", "Comment"]),
        ],
    ),
    TuGroup(
        "src/winmm_wave.cpp",
        [
            _S("WAVEHDR", "WAVEHDR_",
               ["lpData", "dwBufferLength", "dwBytesRecorded", "dwUser",
                "dwFlags", "dwLoops", "lpNext", "reserved"]),
            _S("WAVEOUTCAPSW", "WAVEOUTCAPSW_",
               ["wMid", "wPid", "vDriverVersion", "szPname", "dwFormats", "wChannels", "wReserved1", "dwSupport"]),
            _S("WAVEOUTCAPSA", "WAVEOUTCAPSA_",
               ["wMid", "wPid", "vDriverVersion", "szPname", "dwFormats", "wChannels", "wReserved1", "dwSupport"]),
            _S("WAVEINCAPSW", "WAVEINCAPSW_",
               ["wMid", "wPid", "vDriverVersion", "szPname", "dwFormats", "wChannels", "wReserved1"]),
            _S("MIXERCAPSW", "MIXERCAPSW_",
               ["wMid", "wPid", "vDriverVersion", "szPname", "fdwSupport", "cDestinations"]),
            _S("MIXERLINEW", "MIXERLINEW_",
               ["cbStruct", "dwDestination", "dwSource", "dwLineID", "fdwLine",
                "dwUser", "dwComponentType", "cChannels", "cConnections", "cControls",
                "szShortName", "szName", "Target"]),
            _S("MIXERCONTROLW", "MIXERCONTROLW_",
               ["cbStruct", "dwControlID", "dwControlType", "fdwControl", "cMultipleItems",
                "szShortName", "szName", "Bounds", "Metrics"]),
        ],
    ),
    TuGroup(
        "src/winmm_joy.cpp",
        [
            _S("JOYCAPSW", "JOYCAPSW",
               ["wMid", "wPid", "szPname", "wXmin", "wXmax", "wNumButtons", "wMaxButtons",
                "wNumAxes", "wMaxAxes", "wCaps", "szRegKey", "szOEMVxD"]),
            _S("JOYINFOEX", "JOYINFOEX",
               ["dwSize", "dwFlags", "dwXpos", "dwYpos", "dwZpos", "dwRpos",
                "dwUpos", "dwVpos", "dwButtons", "dwButtonNumber", "dwPOV", "dwReserved1", "dwReserved2"]),
        ],
    ),
    TuGroup(
        "src/xinput.cpp",
        [
            _S("XINPUT_GAMEPAD", "XINPUT_GAMEPAD",
               ["wButtons", "bLeftTrigger", "bRightTrigger", "sThumbLX", "sThumbLY", "sThumbRX", "sThumbRY"]),
            _S("XINPUT_STATE", "XINPUT_STATE", ["dwPacketNumber", "Gamepad"]),
            _S("XINPUT_VIBRATION", "XINPUT_VIBRATION", ["wLeftMotorSpeed", "wRightMotorSpeed"]),
            _S("XINPUT_CAPABILITIES", "XINPUT_CAPABILITIES", ["Type", "SubType", "Flags", "Gamepad", "Vibration"]),
            _S("XINPUT_BATTERY_INFORMATION", "XINPUT_BATTERY_INFORMATION", ["BatteryType", "BatteryLevel"]),
            _S("XINPUT_KEYSTROKE", "XINPUT_KEYSTROKE", ["VirtualKey", "Unicode", "Flags", "UserIndex", "HidCode"]),
        ],
    ),
    TuGroup(
        "src/dinput.cpp",
        [
            _S("DIOBJECTDATAFORMAT", "DIOBJECTDATAFORMAT_", ["pguid", "dwOfs", "dwType", "dwFlags"]),
            _S("DIDATAFORMAT", "DIDATAFORMAT_",
               ["dwSize", "dwObjSize", "dwFlags", "dwDataSize", "dwNumObjs", "rgodf"]),
        ],
    ),
    TuGroup(
        "src/dbghelp.cpp",
        [
            _S("STACKFRAME64", "STACKFRAME64_",
               ["AddrPC", "AddrReturn", "AddrFrame", "AddrStack", "AddrBStore",
                "FuncTableEntry", "Params", "Far", "Virtual", "Reserved", "KdHelp"]),
            _S("IMAGEHLP_LINE64", "IMAGEHLP_LINE64_",
               ["SizeOfStruct", "Key", "LineNumber", "FileName", "Address"]),
        ],
    ),
    TuGroup(
        "src/comm.cpp",
        [
            _S("DCB", "DCB_",
               ["DCBlength", "BaudRate", "wReserved", "XonLim", "XoffLim",
                "ByteSize", "Parity", "StopBits", "XonChar", "XoffChar",
                "ErrorChar", "EofChar", "EvtChar", "wReserved1"]),
            _S("COMMTIMEOUTS", "COMMTIMEOUTS_",
               ["ReadIntervalTimeout", "ReadTotalTimeoutMultiplier", "ReadTotalTimeoutConstant",
                "WriteTotalTimeoutMultiplier", "WriteTotalTimeoutConstant"]),
            _S("COMSTAT", "COMSTAT_", ["cbInQue", "cbOutQue"]),
        ],
    ),
    TuGroup(
        "src/devenum.cpp",
        [
            _S("SP_DEVINFO_DATA", "SP_DEVINFO_DATA", ["cbSize", "ClassGuid", "DevInst", "Reserved"]),
            _S("SP_DEVICE_INTERFACE_DATA", "SP_DEVICE_INTERFACE_DATA",
               ["cbSize", "InterfaceClassGuid", "Flags", "Reserved"]),
        ],
    ),
    TuGroup(
        "src/spawn.cpp",
        [
            _S("STARTUPINFOW", "STARTUPINFOW_",
               ["cb", "lpReserved", "lpDesktop", "lpTitle", "dwX", "dwY", "dwXSize", "dwYSize",
                "dwXCountChars", "dwYCountChars", "dwFillAttribute", "dwFlags", "wShowWindow",
                "cbReserved2", "lpReserved2", "hStdInput", "hStdOutput", "hStdError"]),
            _S("PROCESS_INFORMATION", "PROCESS_INFORMATION_",
               ["hProcess", "hThread", "dwProcessId", "dwThreadId"]),
            _S("WOW64_CONTEXT", "WOW64_CONTEXT_",
               ["ContextFlags", "Dr0", "FloatSave", "SegGs", "Edi", "Esi",
                "Ebx", "Edx", "Ecx", "Eax", "Ebp", "Eip", "SegCs", "EFlags",
                "Esp", "SegSs", "ExtendedRegisters"],
               arch="x64"),
        ],
    ),
    TuGroup(
        "src/rtl_sync.cpp",
        [
            _S("RTL_CRITICAL_SECTION", "CRITICAL_SECTION",
               ["DebugInfo", "LockCount", "RecursionCount", "OwningThread", "LockSemaphore", "SpinCount"]),
        ],
    ),
    TuGroup(
        "src/gdi.cpp",
        [
            _S("DIBSECTION", "DIBSECTION_", ["dsBm", "dsBmih", "dsBitfields", "dshSection", "dsOffset"]),
        ],
    ),
    TuGroup(
        "src/win32u_ext.cpp",
        [
            _S("LOGFONTW", "W32_LOGFONTW",
               ["lfHeight", "lfWidth", "lfEscapement", "lfOrientation", "lfWeight",
                "lfItalic", "lfUnderline", "lfStrikeOut", "lfCharSet", "lfOutPrecision",
                "lfClipPrecision", "lfQuality", "lfPitchAndFamily", "lfFaceName"]),
            _S("TEXTMETRICW", "W32_TEXTMETRICW",
               ["tmHeight", "tmAscent", "tmDescent", "tmInternalLeading", "tmExternalLeading",
                "tmAveCharWidth", "tmMaxCharWidth", "tmWeight", "tmOverhang",
                "tmDigitizedAspectX", "tmDigitizedAspectY", "tmFirstChar", "tmLastChar",
                "tmDefaultChar", "tmBreakChar", "tmItalic", "tmUnderlined",
                "tmStruckOut", "tmPitchAndFamily", "tmCharSet"]),
            _S("NEWTEXTMETRICW", "W32_NEWTEXTMETRICW",
               ["ntmFlags", "ntmSizeEM", "ntmCellHeight", "ntmAvgWidth"]),
            _S("BITMAP", "W32_BITMAP",
               ["bmType", "bmWidth", "bmHeight", "bmWidthBytes", "bmPlanes", "bmBitsPixel", "bmBits"]),
            _S("ICONINFO", "W32_ICONINFO", ["fIcon", "xHotspot", "yHotspot", "hbmMask", "hbmColor"]),
            _S("ICONINFOEXW", "W32_ICONINFOEXW",
               ["cbSize", "fIcon", "xHotspot", "yHotspot", "hbmMask", "hbmColor",
                "wResID", "szModName", "szResName"]),
            _S("GUITHREADINFO", "W32_GUITHREADINFO",
               ["cbSize", "flags", "hwndActive", "hwndFocus", "hwndCapture",
                "hwndMenuOwner", "hwndMoveSize", "hwndCaret", "rcCaret"]),
            _S("LASTINPUTINFO", "W32_LASTINPUTINFO", ["cbSize", "dwTime"]),
            _S("MENUITEMINFOW", "W32_MENUITEMINFOW",
               ["cbSize", "fMask", "fType", "fState", "wID", "hSubMenu",
                "hbmpChecked", "hbmpUnchecked", "dwItemData", "dwTypeData", "cch", "hbmpItem"]),
            _S("WNDCLASSEXW", "W32_WNDCLASSEXW",
               ["cbSize", "style", "lpfnWndProc", "cbClsExtra", "cbWndExtra", "hInstance",
                "hIcon", "hCursor", "hbrBackground", "lpszMenuName", "lpszClassName", "hIconSm"]),
            _S("WNDCLASSEXA", "W32_WNDCLASSEXA",
               ["cbSize", "style", "lpfnWndProc", "cbClsExtra", "cbWndExtra", "hInstance",
                "hIcon", "hCursor", "hbrBackground", "lpszMenuName", "lpszClassName", "hIconSm"]),
            _S("LOGBRUSH", "W32_LOGBRUSH", ["lbStyle", "lbColor", "lbHatch"]),
            _S("XFORM", "W32_XFORM", ["eM11", "eM12", "eM21", "eM22", "eDx", "eDy"]),
            _S("ABC", "W32_ABC", [("abcA", "a"), ("abcB", "b"), ("abcC", "c")]),
            _S("ABCFLOAT", "W32_ABCFLOAT", [("abcfA", "a"), ("abcfB", "b"), ("abcfC", "c")]),
            _S("BLENDFUNCTION", "W32_BLEND",
               ["BlendOp", "BlendFlags", "SourceConstantAlpha", "AlphaFormat"]),
            _S("DOCINFOW", "W32_DOCINFOW",
               ["cbSize", "lpszDocName", "lpszOutput", "lpszDatatype", "fwType"]),
        ],
    ),
    TuGroup(
        "src/winhttp.cpp",
        [
            _S("WINHTTP_CURRENT_USER_IE_PROXY_CONFIG", "IE_PROXY_CONFIG",
               ["fAutoDetect", "lpszAutoConfigUrl", "lpszProxy", "lpszProxyBypass"]),
            _S("WINHTTP_PROXY_INFO", "PROXY_INFO", ["dwAccessType", "lpszProxy", "lpszProxyBypass"]),
            _S("WINHTTP_AUTOPROXY_OPTIONS", "AUTOPROXY_OPTIONS",
               ["dwFlags", "dwAutoDetectFlags", "lpszAutoConfigUrl", "lpvReserved",
                "dwReserved", "fAutoLogonIfChallenged"]),
            _S("WINHTTP_CERTIFICATE_INFO", "CERTIFICATE_INFO",
               ["ftExpiry", "ftStart", "lpszSubjectInfo", "lpszIssuerInfo", "lpszProtocolName",
                "lpszSignatureAlgName", "lpszEncryptionAlgName", "dwKeySize"]),
        ],
    ),
    TuGroup(
        "src/iphlpapi.cpp",
        [
            _S("IP_ADAPTER_INFO", "ADAPTER_INFO",
               ["Next", "ComboIndex", "AdapterName", "Description", "AddressLength", "Address",
                "Index", "Type", "DhcpEnabled", "CurrentIpAddress", "IpAddressList",
                "GatewayList", "DhcpServer", "HaveWins", "LeaseObtained", "LeaseExpires"]),
            _S("MIB_IFROW", "MIB_IFROW_",
               ["wszName", "dwIndex", "dwType", "dwMtu", "dwSpeed", "dwPhysAddrLen",
                "bPhysAddr", "dwAdminStatus", "dwOperStatus", "dwLastChange",
                "dwInOctets", "dwOutOctets", "dwDescrLen", "bDescr"]),
        ],
    ),
]


# ---------------------------------------------------------------------------
# Compiler flag derivation (matching Makefile exactly) & ELF section reader
# ---------------------------------------------------------------------------

def get_titania_cxxflags(root: str, arch: str) -> list:
    """Derive exact g++ flags for arch ('x64' or 'x86') via dry-run `make -Bn`."""
    mk_arch = "i386" if arch == "x86" else "x86_64"
    target = "build32/kernel32.o" if arch == "x86" else "build/kernel32.o"
    try:
        p = subprocess.run(
            ["make", "-Bn", f"ARCH={mk_arch}", target],
            cwd=root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
        )
        for line in p.stdout.splitlines():
            if "g++" in line and "kernel32.cpp" in line:
                toks = line.split("&&", 1)[0].split()
                cleaned = []
                skip = 0
                for t in toks:
                    if skip:
                        skip -= 1
                        continue
                    if t in ("-o", "-MF"):
                        skip = 1
                        continue
                    if t in ("-c", "-MMD", "-MP", "-O2", "-g", "-Wall", "-Wextra") or t.endswith("kernel32.cpp"):
                        continue
                    cleaned.append(t)
                return cleaned + ["-O0", "-w", "-Isrc"]
    except (OSError, subprocess.SubprocessError):
        pass

    # Fallback if make is unavailable (matches Makefile ARCHFLAGS + CXXFLAGS)
    base = [
        "g++", "-std=gnu++20", "-fno-exceptions", "-fno-rtti", "-fno-strict-aliasing",
        "-O0", "-w", "-Iinclude", "-Isrc", "-Ithird_party/vulkan",
        "-D_GNU_SOURCE", "-U_FORTIFY_SOURCE",
    ]
    if arch == "x86":
        base += ["-m32", "-march=i686", "-msse2", "-mfpmath=sse",
                 "-mincoming-stack-boundary=2", "-D_FILE_OFFSET_BITS=64"]
    else:
        base += ["-m64", "-mcx16", "-mincoming-stack-boundary=3"]
    return base


def read_elf_section(obj_path: str, sec_name: str) -> bytes:
    """Read raw bytes of a named section from an ELF32 or ELF64 little-endian .o file."""
    with open(obj_path, "rb") as f:
        data = f.read()
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[5] != 1:
        raise ValueError(f"{obj_path}: not a little-endian ELF file")
    ei_class = data[4]
    if ei_class == 1:  # ELF32
        e_shoff = struct.unpack_from("<I", data, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)
        sh_fmt = "<IIIIIIIIII"
        off_idx, size_idx = 4, 5
    elif ei_class == 2:  # ELF64
        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
        sh_fmt = "<IIQQQQIIQQ"
        off_idx, size_idx = 4, 5
    else:
        raise ValueError(f"{obj_path}: unsupported ELF class {ei_class}")

    secs = [struct.unpack_from(sh_fmt, data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    str_base = secs[e_shstrndx][off_idx]
    target = sec_name.encode("ascii")
    for sh in secs:
        name_off = sh[0]
        end = data.index(b"\0", str_base + name_off)
        if data[str_base + name_off:end] == target:
            so = sh[off_idx]
            sz = sh[size_idx]
            return data[so:so + sz]
    raise KeyError(f"{obj_path}: section {sec_name!r} not found")


# ---------------------------------------------------------------------------
# Probe codegen & parallel extraction
# ---------------------------------------------------------------------------

def _norm_field(f):
    return (f, f) if isinstance(f, str) else (f[0], f[1])


def probe_tu(root: str, cxx_cmd: list, arch: str, group: TuGroup, tmpdir: str, idx: int):
    """Compile one probe TU to .o (no link) and extract LayoutRow entries."""
    active = [s for s in group.specs if s.arch in ("both", arch)]
    if not active:
        return [], None

    inc_path = group.source if os.path.isabs(group.source) else os.path.join(root, group.source)
    lines = [
        group.preamble,
        f'#include "{inc_path}"',
        "#include <stdint.h>",
        "struct _tt_layout_rec { uint32_t sid; uint32_t fid; uint32_t val; };",
        'extern "C" __attribute__((used, section(".tt_layout")))',
        "const _tt_layout_rec _tt_layout_records[] = {",
    ]
    for sid, spec in enumerate(active):
        lines.append(f"    {{ {sid}u, {SENTINEL_SIZEOF}u, (uint32_t)sizeof({spec.titania_type}) }},")
        for fid, f in enumerate(spec.fields):
            _, expr = _norm_field(f)
            lines.append(
                f"    {{ {sid}u, {fid}u, (uint32_t)__builtin_offsetof({spec.titania_type}, {expr}) }},"
            )
    lines.append("};")

    src_path = os.path.join(tmpdir, f"probe_{idx}.cpp")
    obj_path = os.path.join(tmpdir, f"probe_{idx}.o")
    with open(src_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    res = subprocess.run(
        cxx_cmd + ["-c", src_path, "-o", obj_path],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if res.returncode != 0:
        err_tail = "\n".join(res.stderr.splitlines()[:12])
        return [], f"COMPILE_ERROR {group.source} ({arch}):\n{err_tail}"

    raw = read_elf_section(obj_path, ".tt_layout")
    if len(raw) % 12 != 0:
        return [], f"CORRUPT_SECTION {group.source}: len={len(raw)}"

    rows = [
        LayoutRow(win_name=s.win_name, size=0, fields={}, origin=f"{group.source}:{s.titania_type}")
        for s in active
    ]
    for off in range(0, len(raw), 12):
        sid, fid, val = struct.unpack_from("<III", raw, off)
        if fid == SENTINEL_SIZEOF:
            rows[sid].size = val
        else:
            win_f, _ = _norm_field(active[sid].fields[fid])
            rows[sid].fields[win_f] = val
    return rows, None


def extract_titania(root: str, arch: str, jobs: int = 4, probes=None):
    """Extract all Titania struct layouts for arch ('x64' or 'x86')."""
    probes = TITANIA_PROBES if probes is None else probes
    cxx_cmd = get_titania_cxxflags(root, arch)
    all_rows = []
    errors = []
    with tempfile.TemporaryDirectory(prefix=f"tt_layout_{arch}_") as tmpdir:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
            futs = [
                ex.submit(probe_tu, root, cxx_cmd, arch, grp, tmpdir, i)
                for i, grp in enumerate(probes)
            ]
            for fut in futs:
                rows, err = fut.result()
                if err:
                    errors.append(err)
                all_rows.extend(rows)
    return all_rows, errors


# ---------------------------------------------------------------------------
# TSV serialization, parsing, and diff engine
# ---------------------------------------------------------------------------

def format_tsv(rows: list, arch: str, include_origin: bool = False) -> str:
    ptr = 8 if arch == "x64" else 4
    out = [f"# arch={arch} compiler=titania-g++ ptr={ptr}"]
    for r in rows:
        fstr = ",".join(f"{k}:{v}" for k, v in r.fields.items())
        if include_origin and r.origin:
            out.append(f"{r.win_name}\t{r.size}\t{fstr}\t{r.origin}")
        else:
            out.append(f"{r.win_name}\t{r.size}\t{fstr}")
    return "\n".join(out) + "\n"


def parse_tsv(text: str) -> list:
    """Parse TSV lines into list[LayoutRow]. Skips `#` comments and blank lines."""
    rows = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            raise ValueError(f"TSV line {lineno}: expected >=2 tab-separated fields: {line!r}")
        name = parts[0]
        size = int(parts[1])
        fields = {}
        if len(parts) >= 3 and parts[2]:
            for item in parts[2].split(","):
                if not item:
                    continue
                k, v = item.split(":", 1)
                fields[k] = int(v)
        origin = parts[3] if len(parts) >= 4 else ""
        rows.append(LayoutRow(win_name=name, size=size, fields=fields, origin=origin))
    return rows


def diff_layouts(msvc_rows: list, titania_rows: list):
    """Compare Titania layouts against MSVC oracle rows.

    Returns (mismatches: list[str], stats: dict).
    """
    msvc_map = {r.win_name: r for r in msvc_rows}
    mismatches = []
    stats = {
        "titania_total": len(titania_rows),
        "compared": 0,
        "matched": 0,
        "missing_in_msvc": 0,
        "sizeof_mismatches": 0,
        "offset_mismatches": 0,
    }
    for tr in titania_rows:
        mr = msvc_map.get(tr.win_name)
        if mr is None:
            stats["missing_in_msvc"] += 1
            continue
        stats["compared"] += 1
        tag = f"{tr.win_name} [{tr.origin}]" if tr.origin else tr.win_name
        row_ok = True
        if tr.size != mr.size:
            row_ok = False
            stats["sizeof_mismatches"] += 1
            mismatches.append(
                f"SIZEOF_MISMATCH  {tag}: titania={tr.size} vs msvc={mr.size} (delta={tr.size - mr.size:+d})"
            )
        for fname, toff in tr.fields.items():
            if fname not in mr.fields:
                continue
            moff = mr.fields[fname]
            if toff != moff:
                row_ok = False
                stats["offset_mismatches"] += 1
                ftag = f"{tr.win_name}.{fname} [{tr.origin}]" if tr.origin else f"{tr.win_name}.{fname}"
                mismatches.append(
                    f"OFFSET_MISMATCH  {ftag}: titania={toff} vs msvc={moff} (delta={toff - moff:+d})"
                )
        if row_ok:
            stats["matched"] += 1
    return mismatches, stats


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def run_selftest(root: str, jobs: int) -> int:
    print("[selftest] 1/3: synthetic ELF32/ELF64 extraction & i386 8-byte alignment trap...")
    with tempfile.TemporaryDirectory(prefix="tt_layout_selftest_") as td:
        hdr = os.path.join(td, "syn.h")
        with open(hdr, "w", encoding="utf-8") as f:
            f.write(
                "#include <stdint.h>\n"
                "struct SynGood { uint32_t a; uint32_t b; uint64_t c; };\n"
                "struct SynBadI386 { uint32_t tag; uint64_t val; uint32_t tail; };\n"
            )
        syn_group = TuGroup(
            hdr,
            [
                _S("SynGood", "SynGood", ["a", "b", "c"]),
                _S("SynBadI386", "SynBadI386", ["tag", "val", "tail"]),
            ],
        )
        for arch in ("x64", "x86"):
            rows, errs = extract_titania(root, arch, jobs=1, probes=[syn_group])
            assert not errs, f"synthetic {arch} compile failed: {errs}"
            by_name = {r.win_name: r for r in rows}
            assert by_name["SynGood"].size == 16 and by_name["SynGood"].fields == {"a": 0, "b": 4, "c": 8}
            if arch == "x64":
                assert by_name["SynBadI386"].size == 24
                assert by_name["SynBadI386"].fields == {"tag": 0, "val": 8, "tail": 16}
            else:
                # Linux SysV i386 aligns uint64_t to 4 (size=16, val=4), whereas MSVC x86 aligns to 8 (size=24, val=8)!
                assert by_name["SynBadI386"].size == 16
                assert by_name["SynBadI386"].fields == {"tag": 0, "val": 4, "tail": 12}
                msvc_sim = parse_tsv(
                    "# arch=x86 compiler=msvc ptr=4\n"
                    "SynGood\t16\ta:0,b:4,c:8\n"
                    "SynBadI386\t24\ttag:0,val:8,tail:16\n"
                )
                mm, st = diff_layouts(msvc_sim, rows)
                assert st["matched"] == 1 and st["sizeof_mismatches"] == 1 and st["offset_mismatches"] == 2, (mm, st)
                assert any("SIZEOF_MISMATCH" in m and "SynBadI386" in m for m in mm), mm
                assert any("OFFSET_MISMATCH" in m and "SynBadI386.val" in m for m in mm), mm

    print("[selftest] 2/3: TSV round-trip, duplicate-origin diff & workflow regression check...")
    sample = [
        LayoutRow("FOO", 16, {"a": 0, "b": 8}, "src/a.h:FOO"),
        LayoutRow("FOO", 12, {"a": 0, "b": 4}, "src/b.cpp:FOO_"),
    ]
    parsed = parse_tsv(format_tsv(sample, "x86", include_origin=True))
    assert len(parsed) == 2 and parsed[1].origin == "src/b.cpp:FOO_"
    mm, st = diff_layouts([LayoutRow("FOO", 16, {"a": 0, "b": 8})], parsed)
    assert st["compared"] == 2 and st["matched"] == 1 and st["sizeof_mismatches"] == 1 and st["offset_mismatches"] == 1

    wf_path = os.path.join(root, ".github", "workflows", "win-probe-layout.yml")
    if os.path.isfile(wf_path):
        wf_txt = open(wf_path, encoding="utf-8").read()
        assert 'call "$vc"' in wf_txt and "Set-Content -Path build.cmd" in wf_txt, "workflow must run MSVC via build.cmd"
        assert 'cmd /c "`"$vc`"' not in wf_txt, "cmd /c quote-stripping hazard on vcvars path with spaces"
    msvc_src = os.path.join(root, "tools", "win_probe", "struct_layout_msvc.c")
    if os.path.isfile(msvc_src):
        ms_txt = open(msvc_src, encoding="utf-8").read()
        assert 'FN("ExitStatus", Reserved1)' in ms_txt and 'FN("Cr0NpxState", Spare0)' in ms_txt
        assert "F(SpareWORD)" not in ms_txt

    print("[selftest] 3/3: live Titania extraction on BOTH x64 and x86...")
    for arch in ("x64", "x86"):
        rows, errs = extract_titania(root, arch, jobs=jobs)
        if errs:
            for e in errs:
                print(e, file=sys.stderr)
            return 1
        assert len(rows) >= 150, f"expected >=150 Titania structs for {arch}, got {len(rows)}"
        print(f"  [{arch}] extracted {len(rows)} Titania structs across {len(TITANIA_PROBES)} TUs (0 errors)")

    print("[selftest] ALL PASSED")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_dump = sub.add_parser("dump", help="Extract Titania struct layouts as TSV")
    p_dump.add_argument("--arch", choices=("x64", "x86"), required=True)
    p_dump.add_argument("-o", "--output", default="-", help="Output TSV path (default: stdout)")
    p_dump.add_argument("--with-origin", action="store_true", help="Include 4th column with Titania file:type")
    p_dump.add_argument("-j", "--jobs", type=int, default=4)

    p_diff = sub.add_parser("diff", help="Diff Titania struct layouts against MSVC oracle TSV")
    p_diff.add_argument("--arch", choices=("x64", "x86"), required=True)
    p_diff.add_argument("--msvc", required=True, help="Path to struct_layout_win26100_{x64,x86}.tsv")
    p_diff.add_argument("--titania", default="", help="Optional pre-dumped Titania TSV (else extract live)")
    p_diff.add_argument("-j", "--jobs", type=int, default=4)

    p_self = sub.add_parser("selftest", help="Run synthetic + live Titania x64/x86 self-tests")
    p_self.add_argument("-j", "--jobs", type=int, default=4)

    args = ap.parse_args()

    if args.cmd == "selftest":
        sys.exit(run_selftest(REPO_ROOT, args.jobs))

    if args.cmd == "dump":
        rows, errs = extract_titania(REPO_ROOT, args.arch, jobs=args.jobs)
        if errs:
            for e in errs:
                print(e, file=sys.stderr)
            sys.exit(2)
        tsv = format_tsv(rows, args.arch, include_origin=args.with_origin)
        if args.output == "-":
            sys.stdout.write(tsv)
        else:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(tsv)
        sys.exit(0)

    if args.cmd == "diff":
        with open(args.msvc, encoding="utf-8") as f:
            msvc_rows = parse_tsv(f.read())
        if args.titania:
            with open(args.titania, encoding="utf-8") as f:
                tit_rows = parse_tsv(f.read())
        else:
            tit_rows, errs = extract_titania(REPO_ROOT, args.arch, jobs=args.jobs)
            if errs:
                for e in errs:
                    print(e, file=sys.stderr)
                sys.exit(2)
        mismatches, stats = diff_layouts(msvc_rows, tit_rows)
        print(
            f"[{args.arch}] compared={stats['compared']}/{stats['titania_total']} "
            f"matched={stats['matched']} sizeof_mismatches={stats['sizeof_mismatches']} "
            f"offset_mismatches={stats['offset_mismatches']} missing_in_msvc={stats['missing_in_msvc']}"
        )
        for m in mismatches:
            print(f"  {m}")
        sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
