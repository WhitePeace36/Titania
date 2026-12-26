/* Hunt-16 P5B Web/MSHTML/Script regression test:
 *   H16L-16 (P1): p2_web_ifaces MXXMLFilterObj & VBSAXXMLReaderObj SelfPin + post-AppCall raw writes
 *   H16L-17 (P1): p2_web_ifaces H16S-HOST-MALLOC-GUEST (SAXLocator/StandaloneSAXAttributes/SAX DTD/XHR) + xmlHashScan SEH
 *   H16L-19 (P1): p2_web_mshtml_classes ProtocolObj HTTP worker tt_cond_wait_look + tt_process_only_exiter()
 *   H16L-20 (P1): p2_web_mshtml_classes CUriObj SelfPinM + 7 post-AppCall raw writes (GetCurMoniker/GetClientSite/Advise/EnumConnections/CUri)
 *   H16L-21 (P1): p2_web_script_classes multi-dim SAFEARRAY rgsabound[1..cDims-1] + ReDim Preserve oldv.parray probes
 *   H16L-22 (P1): p2_web_script_classes unprobed guest FUNCDESC/TYPEATTR + post-AppCall raw writes + ScriptProcEnum::Next
 *   H16L-23 (P1): p2_web_mshtml_classes & p2_web_script_classes H16S-HOST-MALLOC-GUEST + SAXAttributesObj concurrent UAF
 */
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <activscp.h>
#include <dispex.h>
#include <urlmon.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#define H16_EXC 0xE0001616u

/* Verify pointer lies in committed guest VM (and < 2 GiB on non-LAA i386). */
static int is_guest_readable_ptr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#ifndef __x86_64__
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    if ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) return 0;
    return 1;
}

/* ==== Real SEH __try/__except wrapper (x64 & i386) ==== */
struct seh_node { volatile DWORD code; };
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (r->ExceptionCode != H16_EXC) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (r->ExceptionCode != H16_EXC) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ==== GUIDs ==== */
static const GUID kCLSID_HTMLDocument    = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_AboutProtocol   = { 0x3050F406, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCLSID_HttpProtocol    = { 0x79EAC9E2, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kCLSID_CUri            = { 0xDF2FCE13, 0x25EC, 0x45BB, { 0x9D,0x4C,0xCE,0xCD,0x47,0xC2,0x43,0x0C } };
static const GUID kCLSID_VBScript        = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
static const GUID kCLSID_ScriptControl   = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
static const GUID kCLSID_SAXXMLReader60  = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_SAXAttributes60 = { 0x88D96A0E, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_MXXMLWriter60   = { 0x88D96A0F, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_MockH16Eng      = { 0x16161616, 0x1440, 0x4000, { 0x80,0x00,0x00,0x00,0x00,0x00,0x16,0x22 } };

static const GUID kIID_NULL              = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const GUID kIID_ISAXXMLReader     = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81,0xC0,0xCD,0xC7,0xBD,0x2A,0x08,0x02 } };
static const GUID kIID_IVBSAXXMLReader   = { 0x8C033CAA, 0x6CD6, 0x4F73, { 0xB7,0x28,0x45,0x31,0xAF,0x74,0x94,0x5F } };
static const GUID kIID_IMXXMLFilter      = { 0xC90352F7, 0x643C, 0x4FBC, { 0xBB,0x23,0xE9,0x96,0xEB,0x2D,0x51,0xFD } };
static const GUID kIID_ISAXContentHandler = { 0x1545CDFA, 0x9E4E, 0x4497, { 0xA8,0xA4,0x2B,0xF7,0xD0,0x11,0x2C,0x44 } };
static const GUID kIID_ISAXLexicalHandler = { 0x7F85D5F5, 0x47A8, 0x4497, { 0xBD,0xA5,0x84,0xBA,0x04,0x81,0x9E,0xA6 } };
static const GUID kIID_ISAXDeclHandler    = { 0x862629AC, 0x771A, 0x47B2, { 0x83,0x37,0x4E,0x68,0x43,0xC1,0xBE,0x90 } };
static const GUID kIID_ISAXDTDHandler     = { 0xE15C1BAF, 0xAFB3, 0x4D60, { 0x8C,0x36,0x19,0xA8,0xC4,0x5D,0xEF,0xED } };
static const GUID kIID_ISAXErrorHandler   = { 0xA60511C4, 0xCCF5, 0x479E, { 0x98,0xA3,0xDC,0x8D,0xC5,0x45,0xB7,0xD0 } };
static const GUID kIID_ISAXAttributes     = { 0xF078ABE1, 0x45D2, 0x4832, { 0x91,0xEA,0x44,0x66,0xCE,0x2F,0x25,0xC9 } };
static const GUID kIID_IMXAttributes      = { 0xF10D27CC, 0x3EC0, 0x415C, { 0x8E,0xD8,0x77,0xAB,0x1C,0x5E,0x72,0x62 } };
static const GUID kIID_IMXWriter          = { 0x4D7FF4BA, 0x1565, 0x4EA8, { 0x94,0xE1,0x6E,0x72,0x4A,0x46,0xF9,0x8D } };
static const GUID kIID_IScriptControl     = { 0x0E59F1D3, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
static const GUID kIID_IConnectionPointContainer = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID kIID_IPropertyNotifySink = { 0x9BFBBC02, 0xEFF1, 0x101A, { 0x84,0xED,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID kIID_IInternetProtocol   = { 0x79EAC9E4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IInternetProtocolSink = { 0x79EAC9E5, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };

/* ==== Minimal COM C vtable declarations ==== */
typedef struct ISAXLocatorC ISAXLocatorC;
typedef struct ISAXLocatorCVtbl {
    HRESULT (WINAPI *QueryInterface)(ISAXLocatorC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXLocatorC *);
    ULONG   (WINAPI *Release)(ISAXLocatorC *);
    HRESULT (WINAPI *getColumnNumber)(ISAXLocatorC *, int32_t *);
    HRESULT (WINAPI *getLineNumber)(ISAXLocatorC *, int32_t *);
    HRESULT (WINAPI *getPublicId)(ISAXLocatorC *, const WCHAR **);
    HRESULT (WINAPI *getSystemId)(ISAXLocatorC *, const WCHAR **);
} ISAXLocatorCVtbl;
struct ISAXLocatorC { const ISAXLocatorCVtbl *lpVtbl; };

typedef struct ISAXAttributesC ISAXAttributesC;
typedef struct ISAXAttributesCVtbl {
    HRESULT (WINAPI *QueryInterface)(ISAXAttributesC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXAttributesC *);
    ULONG   (WINAPI *Release)(ISAXAttributesC *);
    HRESULT (WINAPI *getLength)(ISAXAttributesC *, int32_t *);
    HRESULT (WINAPI *getURI)(ISAXAttributesC *, int32_t, const WCHAR **, int32_t *);
    HRESULT (WINAPI *getLocalName)(ISAXAttributesC *, int32_t, const WCHAR **, int32_t *);
    HRESULT (WINAPI *getQName)(ISAXAttributesC *, int32_t, const WCHAR **, int32_t *);
    HRESULT (WINAPI *getName)(ISAXAttributesC *, int32_t, const WCHAR **, int32_t *, const WCHAR **, int32_t *, const WCHAR **, int32_t *);
    HRESULT (WINAPI *getIndexFromName)(ISAXAttributesC *, const WCHAR *, int32_t, const WCHAR *, int32_t, int32_t *);
    HRESULT (WINAPI *getIndexFromQName)(ISAXAttributesC *, const WCHAR *, int32_t, int32_t *);
    HRESULT (WINAPI *getType)(ISAXAttributesC *, int32_t, const WCHAR **, int32_t *);
    HRESULT (WINAPI *getTypeFromName)(ISAXAttributesC *, const WCHAR *, int32_t, const WCHAR *, int32_t, const WCHAR **, int32_t *);
    HRESULT (WINAPI *getTypeFromQName)(ISAXAttributesC *, const WCHAR *, int32_t, const WCHAR **, int32_t *);
    HRESULT (WINAPI *getValue)(ISAXAttributesC *, int32_t, const WCHAR **, int32_t *);
    HRESULT (WINAPI *getValueFromName)(ISAXAttributesC *, const WCHAR *, int32_t, const WCHAR *, int32_t, const WCHAR **, int32_t *);
    HRESULT (WINAPI *getValueFromQName)(ISAXAttributesC *, const WCHAR *, int32_t, const WCHAR **, int32_t *);
} ISAXAttributesCVtbl;
struct ISAXAttributesC { const ISAXAttributesCVtbl *lpVtbl; };

typedef struct IMXAttributesC IMXAttributesC;
typedef struct IMXAttributesCVtbl {
    HRESULT (WINAPI *QueryInterface)(IMXAttributesC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMXAttributesC *);
    ULONG   (WINAPI *Release)(IMXAttributesC *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMXAttributesC *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMXAttributesC *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IMXAttributesC *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMXAttributesC *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *addAttribute)(IMXAttributesC *, BSTR, BSTR, BSTR, BSTR, BSTR);
    HRESULT (WINAPI *addAttributeFromIndex)(IMXAttributesC *, VARIANT, int32_t);
    HRESULT (WINAPI *clear)(IMXAttributesC *);
    HRESULT (WINAPI *removeAttribute)(IMXAttributesC *, int32_t);
    HRESULT (WINAPI *setAttribute)(IMXAttributesC *, int32_t, BSTR, BSTR, BSTR, BSTR, BSTR);
    HRESULT (WINAPI *setAttributes)(IMXAttributesC *, VARIANT);
    HRESULT (WINAPI *setLocalName)(IMXAttributesC *, int32_t, BSTR);
    HRESULT (WINAPI *setQName)(IMXAttributesC *, int32_t, BSTR);
    HRESULT (WINAPI *setType)(IMXAttributesC *, int32_t, BSTR);
    HRESULT (WINAPI *setURI)(IMXAttributesC *, int32_t, BSTR);
    HRESULT (WINAPI *setValue)(IMXAttributesC *, int32_t, BSTR);
} IMXAttributesCVtbl;
struct IMXAttributesC { const IMXAttributesCVtbl *lpVtbl; };

typedef struct ISAXXMLReaderC ISAXXMLReaderC;
typedef struct ISAXXMLReaderCVtbl {
    HRESULT (WINAPI *QueryInterface)(ISAXXMLReaderC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXXMLReaderC *);
    ULONG   (WINAPI *Release)(ISAXXMLReaderC *);
    HRESULT (WINAPI *getFeature)(ISAXXMLReaderC *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(ISAXXMLReaderC *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(ISAXXMLReaderC *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(ISAXXMLReaderC *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(ISAXXMLReaderC *, IUnknown **);
    HRESULT (WINAPI *putEntityResolver)(ISAXXMLReaderC *, IUnknown *);
    HRESULT (WINAPI *getContentHandler)(ISAXXMLReaderC *, IUnknown **);
    HRESULT (WINAPI *putContentHandler)(ISAXXMLReaderC *, IUnknown *);
    HRESULT (WINAPI *getDTDHandler)(ISAXXMLReaderC *, IUnknown **);
    HRESULT (WINAPI *putDTDHandler)(ISAXXMLReaderC *, IUnknown *);
    HRESULT (WINAPI *getErrorHandler)(ISAXXMLReaderC *, IUnknown **);
    HRESULT (WINAPI *putErrorHandler)(ISAXXMLReaderC *, IUnknown *);
    HRESULT (WINAPI *getBaseURL)(ISAXXMLReaderC *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(ISAXXMLReaderC *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(ISAXXMLReaderC *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(ISAXXMLReaderC *, const WCHAR *);
    HRESULT (WINAPI *parse)(ISAXXMLReaderC *, VARIANT);
    HRESULT (WINAPI *parseURL)(ISAXXMLReaderC *, const WCHAR *);
} ISAXXMLReaderCVtbl;
struct ISAXXMLReaderC { const ISAXXMLReaderCVtbl *lpVtbl; };

typedef struct IVBSAXXMLReaderC IVBSAXXMLReaderC;
typedef struct IVBSAXXMLReaderCVtbl {
    HRESULT (WINAPI *QueryInterface)(IVBSAXXMLReaderC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IVBSAXXMLReaderC *);
    ULONG   (WINAPI *Release)(IVBSAXXMLReaderC *);
    HRESULT (WINAPI *GetTypeInfoCount)(IVBSAXXMLReaderC *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IVBSAXXMLReaderC *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IVBSAXXMLReaderC *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IVBSAXXMLReaderC *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *getFeature)(IVBSAXXMLReaderC *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(IVBSAXXMLReaderC *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(IVBSAXXMLReaderC *, BSTR, VARIANT *);
    HRESULT (WINAPI *putProperty)(IVBSAXXMLReaderC *, BSTR, VARIANT);
    HRESULT (WINAPI *get_entityResolver)(IVBSAXXMLReaderC *, IUnknown **);
    HRESULT (WINAPI *putref_entityResolver)(IVBSAXXMLReaderC *, IUnknown *);
    HRESULT (WINAPI *get_contentHandler)(IVBSAXXMLReaderC *, IUnknown **);
    HRESULT (WINAPI *putref_contentHandler)(IVBSAXXMLReaderC *, IUnknown *);
} IVBSAXXMLReaderCVtbl;
struct IVBSAXXMLReaderC { const IVBSAXXMLReaderCVtbl *lpVtbl; };

typedef struct IMXXMLFilterC IMXXMLFilterC;
typedef struct IMXXMLFilterCVtbl {
    HRESULT (WINAPI *QueryInterface)(IMXXMLFilterC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMXXMLFilterC *);
    ULONG   (WINAPI *Release)(IMXXMLFilterC *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMXXMLFilterC *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMXXMLFilterC *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IMXXMLFilterC *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMXXMLFilterC *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *getFeature)(IMXXMLFilterC *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(IMXXMLFilterC *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(IMXXMLFilterC *, BSTR, VARIANT *);
    HRESULT (WINAPI *putProperty)(IMXXMLFilterC *, BSTR, VARIANT);
    HRESULT (WINAPI *get_entityResolver)(IMXXMLFilterC *, IUnknown **);
    HRESULT (WINAPI *putref_entityResolver)(IMXXMLFilterC *, IUnknown *);
    HRESULT (WINAPI *get_contentHandler)(IMXXMLFilterC *, IUnknown **);
    HRESULT (WINAPI *putref_contentHandler)(IMXXMLFilterC *, IUnknown *);
    HRESULT (WINAPI *get_dtdHandler)(IMXXMLFilterC *, IUnknown **);
    HRESULT (WINAPI *putref_dtdHandler)(IMXXMLFilterC *, IUnknown *);
    HRESULT (WINAPI *get_errorHandler)(IMXXMLFilterC *, IUnknown **);
    HRESULT (WINAPI *putref_errorHandler)(IMXXMLFilterC *, IUnknown *);
} IMXXMLFilterCVtbl;
struct IMXXMLFilterC { const IMXXMLFilterCVtbl *lpVtbl; };

typedef struct IMXWriterC IMXWriterC;
typedef struct IMXWriterCVtbl {
    HRESULT (WINAPI *QueryInterface)(IMXWriterC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMXWriterC *);
    ULONG   (WINAPI *Release)(IMXWriterC *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMXWriterC *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMXWriterC *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IMXWriterC *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMXWriterC *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_output)(IMXWriterC *, VARIANT);
    HRESULT (WINAPI *get_output)(IMXWriterC *, VARIANT *);
    HRESULT (WINAPI *put_encoding)(IMXWriterC *, BSTR);
    HRESULT (WINAPI *get_encoding)(IMXWriterC *, BSTR *);
    HRESULT (WINAPI *put_byteOrderMark)(IMXWriterC *, VARIANT_BOOL);
    HRESULT (WINAPI *get_byteOrderMark)(IMXWriterC *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_indent)(IMXWriterC *, VARIANT_BOOL);
    HRESULT (WINAPI *get_indent)(IMXWriterC *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_standalone)(IMXWriterC *, VARIANT_BOOL);
    HRESULT (WINAPI *get_standalone)(IMXWriterC *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_omitXMLDeclaration)(IMXWriterC *, VARIANT_BOOL);
    HRESULT (WINAPI *get_omitXMLDeclaration)(IMXWriterC *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_version)(IMXWriterC *, BSTR);
    HRESULT (WINAPI *get_version)(IMXWriterC *, BSTR *);
    HRESULT (WINAPI *put_disableOutputEscaping)(IMXWriterC *, VARIANT_BOOL);
    HRESULT (WINAPI *get_disableOutputEscaping)(IMXWriterC *, VARIANT_BOOL *);
    HRESULT (WINAPI *flush)(IMXWriterC *);
} IMXWriterCVtbl;
struct IMXWriterC { const IMXWriterCVtbl *lpVtbl; };

typedef struct IScriptProcedureCollC IScriptProcedureCollC;
typedef struct IScriptProcedureCollCVtbl {
    HRESULT (WINAPI *QueryInterface)(IScriptProcedureCollC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptProcedureCollC *);
    ULONG   (WINAPI *Release)(IScriptProcedureCollC *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptProcedureCollC *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptProcedureCollC *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptProcedureCollC *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptProcedureCollC *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(IScriptProcedureCollC *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IScriptProcedureCollC *, VARIANT, IDispatch **);
    HRESULT (WINAPI *get_Count)(IScriptProcedureCollC *, LONG *);
} IScriptProcedureCollCVtbl;
struct IScriptProcedureCollC { const IScriptProcedureCollCVtbl *lpVtbl; };

typedef struct IScriptModuleCollC IScriptModuleCollC;
typedef struct IScriptModuleCollCVtbl {
    HRESULT (WINAPI *QueryInterface)(IScriptModuleCollC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptModuleCollC *);
    ULONG   (WINAPI *Release)(IScriptModuleCollC *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptModuleCollC *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptModuleCollC *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptModuleCollC *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptModuleCollC *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(IScriptModuleCollC *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IScriptModuleCollC *, VARIANT, IDispatch **);
    HRESULT (WINAPI *get_Count)(IScriptModuleCollC *, LONG *);
    HRESULT (WINAPI *Add)(IScriptModuleCollC *, BSTR, VARIANT *, IDispatch **);
} IScriptModuleCollCVtbl;
struct IScriptModuleCollC { const IScriptModuleCollCVtbl *lpVtbl; };

typedef struct IScriptControlC IScriptControlC;
typedef struct IScriptControlCVtbl {
    HRESULT (WINAPI *QueryInterface)(IScriptControlC *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptControlC *);
    ULONG   (WINAPI *Release)(IScriptControlC *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptControlC *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptControlC *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptControlC *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptControlC *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Language)(IScriptControlC *, BSTR *);
    HRESULT (WINAPI *put_Language)(IScriptControlC *, BSTR);
    HRESULT (WINAPI *get_State)(IScriptControlC *, LONG *);
    HRESULT (WINAPI *put_State)(IScriptControlC *, LONG);
    HRESULT (WINAPI *put_SitehWnd)(IScriptControlC *, LONG);
    HRESULT (WINAPI *get_SitehWnd)(IScriptControlC *, LONG *);
    HRESULT (WINAPI *get_Timeout)(IScriptControlC *, LONG *);
    HRESULT (WINAPI *put_Timeout)(IScriptControlC *, LONG);
    HRESULT (WINAPI *get_AllowUI)(IScriptControlC *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_AllowUI)(IScriptControlC *, VARIANT_BOOL);
    HRESULT (WINAPI *get_UseSafeSubset)(IScriptControlC *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_UseSafeSubset)(IScriptControlC *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Modules)(IScriptControlC *, IScriptModuleCollC **);
    HRESULT (WINAPI *get_Error)(IScriptControlC *, IDispatch **);
    HRESULT (WINAPI *get_CodeObject)(IScriptControlC *, IDispatch **);
    HRESULT (WINAPI *get_Procedures)(IScriptControlC *, IScriptProcedureCollC **);
} IScriptControlCVtbl;
struct IScriptControlC { const IScriptControlCVtbl *lpVtbl; };

/* ============================================================================
 * 1. H16L-16: MXXMLFilterObj & VBSAXXMLReaderObj SelfPin + post-AppCall writes
 * ============================================================================ */
typedef struct HostileSaxHandler {
    const void *lpVtbl;
    volatile LONG refs;
    IUnknown *release_target;
    void *protect_page;
    int protect_on_addref;
    int protect_on_qi;
    int throw_on_release_after_qi;
    int saw_qi_disp;
} HostileSaxHandler;

static HRESULT WINAPI hsh_qi(void *iface, REFIID riid, void **ppv)
{
    HostileSaxHandler *h = (HostileSaxHandler *)iface;
    if (h->release_target) {
        IUnknown *t = h->release_target;
        h->release_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (h->protect_on_qi && h->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(h->protect_page, 4096, PAGE_NOACCESS, &oldp);
        h->protect_on_qi = 0;
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) ||
        IsEqualIID(riid, &kIID_ISAXContentHandler) || IsEqualIID(riid, &kIID_ISAXLexicalHandler)) {
        if (IsEqualIID(riid, &IID_IDispatch)) h->saw_qi_disp = 1;
        InterlockedIncrement(&h->refs);
        *ppv = h;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hsh_addref(void *iface)
{
    HostileSaxHandler *h = (HostileSaxHandler *)iface;
    if (h->protect_on_addref && h->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(h->protect_page, 4096, PAGE_NOACCESS, &oldp);
        h->protect_on_addref = 0;
    }
    return (ULONG)InterlockedIncrement(&h->refs);
}
static ULONG WINAPI hsh_release(void *iface)
{
    HostileSaxHandler *h = (HostileSaxHandler *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&h->refs);
    if (h->throw_on_release_after_qi && h->saw_qi_disp) {
        h->throw_on_release_after_qi = 0;
        RaiseException(H16_EXC, 0, 0, NULL);
    }
    return r;
}

struct vb_getprop_arg { IVBSAXXMLReaderC *vbr; BSTR prop; VARIANT *out; HRESULT hr; };
static void call_vb_getprop(void *p)
{
    struct vb_getprop_arg *a = (struct vb_getprop_arg *)p;
    a->hr = a->vbr->lpVtbl->getProperty(a->vbr, a->prop, a->out);
}
static HRESULT WINAPI hsh_stub(void *iface) { (void)iface; return S_OK; }

static const void *const kHostileSaxVtbl[18] = {
    (void *)hsh_qi, (void *)hsh_addref, (void *)hsh_release,
    (void *)hsh_stub, (void *)hsh_stub, (void *)hsh_stub, (void *)hsh_stub,
    (void *)hsh_stub, (void *)hsh_stub, (void *)hsh_stub, (void *)hsh_stub,
    (void *)hsh_stub, (void *)hsh_stub, (void *)hsh_stub, (void *)hsh_stub,
    (void *)hsh_stub, (void *)hsh_stub, (void *)hsh_stub,
};

static void test_h16l_16(void)
{
    void *page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(page != NULL, "H16L-16 VirtualAlloc");
    if (!page) return;
    DWORD oldp = 0;

    /* 1a. MXXMLFilterObj::putref_contentHandler SelfPin + get_contentHandler post-AppCall poke */
    ISAXXMLReaderC *rdr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&rdr);
    CHECK(SUCCEEDED(hr) && rdr, "H16L-16 create SAXXMLReader60 hr=0x%lx", (unsigned long)hr);
    if (rdr) {
        IMXXMLFilterC *flt = NULL;
        hr = rdr->lpVtbl->QueryInterface(rdr, &kIID_IMXXMLFilter, (void **)&flt);
        CHECK(SUCCEEDED(hr) && flt, "H16L-16 QI IMXXMLFilter hr=0x%lx", (unsigned long)hr);
        if (flt) {
            HostileSaxHandler h;
            memset(&h, 0, sizeof(h));
            h.lpVtbl = kHostileSaxVtbl;
            h.refs = 1;
            h.release_target = (IUnknown *)flt; /* drops caller's only ref to flt during QI! */
            hr = flt->lpVtbl->putref_contentHandler(flt, (IUnknown *)&h);
            CHECK(SUCCEEDED(hr), "H16L-16 putref_contentHandler SelfPin hr=0x%lx", (unsigned long)hr);
            /* flt was released by callback; re-QI for post-AppCall get_contentHandler test */
            flt = NULL;
            hr = rdr->lpVtbl->QueryInterface(rdr, &kIID_IMXXMLFilter, (void **)&flt);
            CHECK(SUCCEEDED(hr) && flt, "H16L-16 re-QI IMXXMLFilter");
            if (flt) {
                h.protect_page = page;
                h.protect_on_addref = 1;
                hr = flt->lpVtbl->get_contentHandler(flt, (IUnknown **)page);
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                CHECK(hr == E_POINTER, "H16L-16 MXXMLFilter::get_contentHandler post-AppCall poke hr=0x%lx", (unsigned long)hr);
                flt->lpVtbl->Release(flt);
            }
            /* Direct ISAXXMLReader::getContentHandler post-AppCall poke (R1 #2) */
            h.protect_page = page;
            h.protect_on_addref = 1;
            hr = rdr->lpVtbl->getContentHandler(rdr, (IUnknown **)page);
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER, "H16L-16 ISAXXMLReader::getContentHandler post-AppCall poke hr=0x%lx", (unsigned long)hr);
            rdr->lpVtbl->putContentHandler(rdr, NULL);
            CHECK(h.refs == 1, "H16L-16 handler refcount balanced (%ld)", (long)h.refs);
        }

        /* 1b. VBSAXXMLReaderObj::getProperty SelfPin + post-AppCall poke + SEH Release no-leak (R1 #1) */
        IVBSAXXMLReaderC *vbr = NULL;
        hr = rdr->lpVtbl->QueryInterface(rdr, &kIID_IVBSAXXMLReader, (void **)&vbr);
        CHECK(SUCCEEDED(hr) && vbr, "H16L-16 QI IVBSAXXMLReader hr=0x%lx", (unsigned long)hr);
        if (vbr) {
            HostileSaxHandler lex;
            memset(&lex, 0, sizeof(lex));
            lex.lpVtbl = kHostileSaxVtbl;
            lex.refs = 1;
            BSTR prop = SysAllocString(L"http://xml.org/sax/properties/lexical-handler");
            VARIANT vset;
            VariantInit(&vset);
            vset.vt = VT_UNKNOWN;
            vset.punkVal = (IUnknown *)&lex;
            hr = rdr->lpVtbl->putProperty(rdr, prop, vset);
            CHECK(SUCCEEDED(hr), "H16L-16 putProperty lexical-handler hr=0x%lx", (unsigned long)hr);

            /* SEH throw inside orig_g Release() after QI(IDispatch) succeeds must NOT leak disp */
            VARIANT vout;
            VariantInit(&vout);
            lex.saw_qi_disp = 0;
            lex.throw_on_release_after_qi = 1;
            struct vb_getprop_arg vga = { vbr, prop, &vout, S_OK };
            struct seh_node sn = { 0 };
            int caught = seh_call(call_vb_getprop, &vga, &sn);
            CHECK(caught == 1 && sn.code == H16_EXC, "H16L-16 VBSAXXMLReader::getProperty SEH on orig Release caught=%d", caught);
            CHECK(lex.refs == 2, "H16L-16 VBSAXXMLReader::getProperty SEH disp ref released (refs=%ld, expect 2)", (long)lex.refs);

            lex.release_target = (IUnknown *)vbr; /* releases caller's only ref to vbr during QI(IDispatch)! */
            lex.protect_page = page;
            lex.protect_on_qi = 1;
            hr = vbr->lpVtbl->getProperty(vbr, prop, (VARIANT *)page);
            VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER, "H16L-16 VBSAXXMLReader::getProperty SelfPin+poke hr=0x%lx", (unsigned long)hr);
            VariantInit(&vset);
            rdr->lpVtbl->putProperty(rdr, prop, vset);
            SysFreeString(prop);
            CHECK(lex.refs == 1, "H16L-16 lex refcount balanced (%ld)", (long)lex.refs);
        }
        rdr->lpVtbl->Release(rdr);
    }
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ============================================================================
 * 2. H16L-17 & H16L-23(SAX): Guest-heap strings in SAX callbacks + xmlHashScan SEH
 * ============================================================================ */
typedef struct SaxAuditSink {
    const void *lpVtbl;
    volatile LONG refs;
    int bad_ptrs;
    int seen_dtd;
    int seen_ent;
    int seen_elem_decl;
    int seen_notation;
    int seen_comment;
    int seen_start_elem;
    int seen_chars;
    int seen_pi;
    int seen_fatal;
    int throw_on_notation;
    int loc_checked;
} SaxAuditSink;

static void check_guest_str(SaxAuditSink *s, const WCHAR *p, int32_t n)
{
    if (n > 0 || p != NULL) {
        if (!is_guest_readable_ptr(p)) s->bad_ptrs++;
    }
}

static HRESULT WINAPI sas_qi(void *iface, REFIID riid, void **ppv)
{
    SaxAuditSink *s = (SaxAuditSink *)iface;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_ISAXContentHandler) ||
        IsEqualIID(riid, &kIID_ISAXLexicalHandler) || IsEqualIID(riid, &kIID_ISAXDeclHandler) ||
        IsEqualIID(riid, &kIID_ISAXDTDHandler) || IsEqualIID(riid, &kIID_ISAXErrorHandler)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sas_addref(void *iface) { return (ULONG)InterlockedIncrement(&((SaxAuditSink *)iface)->refs); }
static ULONG WINAPI sas_release(void *iface) { return (ULONG)InterlockedDecrement(&((SaxAuditSink *)iface)->refs); }

/* ContentHandler methods */
static HRESULT WINAPI sas_putDocLoc(void *iface, ISAXLocatorC *loc)
{
    SaxAuditSink *s = (SaxAuditSink *)iface;
    if (loc) {
        const WCHAR *sys = NULL;
        if (SUCCEEDED(loc->lpVtbl->getSystemId(loc, &sys)) && sys) {
            s->loc_checked++;
            if (!is_guest_readable_ptr(sys)) s->bad_ptrs++;
        }
    }
    return S_OK;
}
static HRESULT WINAPI sas_startDoc(void *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI sas_endDoc(void *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI sas_startPfx(void *iface, const WCHAR *p, int32_t np, const WCHAR *u, int32_t nu)
{
    SaxAuditSink *s = (SaxAuditSink *)iface;
    check_guest_str(s, p, np); check_guest_str(s, u, nu);
    return S_OK;
}
static HRESULT WINAPI sas_endPfx(void *iface, const WCHAR *p, int32_t np)
{
    check_guest_str((SaxAuditSink *)iface, p, np);
    return S_OK;
}
static HRESULT WINAPI sas_startElem(void *iface, const WCHAR *u, int32_t nu, const WCHAR *l, int32_t nl,
                                    const WCHAR *q, int32_t nq, ISAXAttributesC *att)
{
    SaxAuditSink *s = (SaxAuditSink *)iface;
    s->seen_start_elem++;
    check_guest_str(s, u, nu); check_guest_str(s, l, nl); check_guest_str(s, q, nq);
    if (att) {
        int32_t len = 0;
        if (SUCCEEDED(att->lpVtbl->getLength(att, &len)) && len > 0) {
            const WCHAR *val = NULL; int32_t vn = 0;
            if (SUCCEEDED(att->lpVtbl->getValue(att, 0, &val, &vn))) check_guest_str(s, val, vn);
        }
    }
    return S_OK;
}
static HRESULT WINAPI sas_endElem(void *iface, const WCHAR *u, int32_t nu, const WCHAR *l, int32_t nl, const WCHAR *q, int32_t nq)
{
    SaxAuditSink *s = (SaxAuditSink *)iface;
    check_guest_str(s, u, nu); check_guest_str(s, l, nl); check_guest_str(s, q, nq);
    return S_OK;
}
static HRESULT WINAPI sas_chars(void *iface, const WCHAR *c, int32_t nc)
{
    SaxAuditSink *s = (SaxAuditSink *)iface;
    s->seen_chars++;
    check_guest_str(s, c, nc);
    return S_OK;
}
static HRESULT WINAPI sas_ignWs(void *iface, const WCHAR *c, int32_t nc) { check_guest_str((SaxAuditSink *)iface, c, nc); return S_OK; }
static HRESULT WINAPI sas_pi(void *iface, const WCHAR *t, int32_t nt, const WCHAR *d, int32_t nd)
{
    SaxAuditSink *s = (SaxAuditSink *)iface;
    s->seen_pi++;
    check_guest_str(s, t, nt); check_guest_str(s, d, nd);
    return S_OK;
}
static HRESULT WINAPI sas_skipEnt(void *iface, const WCHAR *n, int32_t nn) { check_guest_str((SaxAuditSink *)iface, n, nn); return S_OK; }

/* LexicalHandler */
typedef struct SaxLexSink { const void *lpVtbl; SaxAuditSink *parent; } SaxLexSink;
static HRESULT WINAPI slx_qi(void *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ISAXLexicalHandler)) {
        InterlockedIncrement(&((SaxLexSink *)i)->parent->refs); *p = i; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI slx_ar(void *i) { return sas_addref(((SaxLexSink *)i)->parent); }
static ULONG WINAPI slx_rl(void *i) { return sas_release(((SaxLexSink *)i)->parent); }
static HRESULT WINAPI slx_startDTD(void *i, const WCHAR *n, int32_t nn, const WCHAR *p, int32_t np, const WCHAR *sy, int32_t ns)
{
    SaxAuditSink *s = ((SaxLexSink *)i)->parent;
    s->seen_dtd++;
    check_guest_str(s, n, nn); check_guest_str(s, p, np); check_guest_str(s, sy, ns);
    return S_OK;
}
static HRESULT WINAPI slx_endDTD(void *i) { (void)i; return S_OK; }
static HRESULT WINAPI slx_ent(void *i, const WCHAR *n, int32_t nn) { (void)i; (void)n; (void)nn; return S_OK; }
static HRESULT WINAPI slx_cdata(void *i) { (void)i; return S_OK; }
static HRESULT WINAPI slx_comment(void *i, const WCHAR *c, int32_t nc)
{
    SaxAuditSink *s = ((SaxLexSink *)i)->parent;
    s->seen_comment++;
    check_guest_str(s, c, nc);
    return S_OK;
}

/* DeclHandler */
typedef struct SaxDeclSink { const void *lpVtbl; SaxAuditSink *parent; } SaxDeclSink;
static HRESULT WINAPI sdl_qi(void *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ISAXDeclHandler)) {
        InterlockedIncrement(&((SaxDeclSink *)i)->parent->refs); *p = i; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sdl_ar(void *i) { return sas_addref(((SaxDeclSink *)i)->parent); }
static ULONG WINAPI sdl_rl(void *i) { return sas_release(((SaxDeclSink *)i)->parent); }
static HRESULT WINAPI sdl_elemDecl(void *i, const WCHAR *n, int32_t nn, const WCHAR *m, int32_t nm)
{
    SaxAuditSink *s = ((SaxDeclSink *)i)->parent;
    s->seen_elem_decl++;
    check_guest_str(s, n, nn); check_guest_str(s, m, nm);
    return S_OK;
}
static HRESULT WINAPI sdl_attrDecl(void *i, const WCHAR *a, int32_t na, const WCHAR *b, int32_t nb,
                                   const WCHAR *c, int32_t nc, const WCHAR *d, int32_t nd, const WCHAR *e, int32_t ne)
{ (void)i;(void)a;(void)na;(void)b;(void)nb;(void)c;(void)nc;(void)d;(void)nd;(void)e;(void)ne; return S_OK; }
static HRESULT WINAPI sdl_intEnt(void *i, const WCHAR *n, int32_t nn, const WCHAR *v, int32_t nv)
{
    SaxAuditSink *s = ((SaxDeclSink *)i)->parent;
    s->seen_ent++;
    check_guest_str(s, n, nn); check_guest_str(s, v, nv);
    return S_OK;
}
static HRESULT WINAPI sdl_extEnt(void *i, const WCHAR *n, int32_t nn, const WCHAR *p, int32_t np, const WCHAR *sy, int32_t ns)
{
    SaxAuditSink *s = ((SaxDeclSink *)i)->parent;
    check_guest_str(s, n, nn); check_guest_str(s, p, np); check_guest_str(s, sy, ns);
    return S_OK;
}

/* DTDHandler */
typedef struct SaxDtdSink { const void *lpVtbl; SaxAuditSink *parent; } SaxDtdSink;
static HRESULT WINAPI sdt_qi(void *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ISAXDTDHandler)) {
        InterlockedIncrement(&((SaxDtdSink *)i)->parent->refs); *p = i; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sdt_ar(void *i) { return sas_addref(((SaxDtdSink *)i)->parent); }
static ULONG WINAPI sdt_rl(void *i) { return sas_release(((SaxDtdSink *)i)->parent); }
static HRESULT WINAPI sdt_notDecl(void *i, const WCHAR *n, int32_t nn, const WCHAR *p, int32_t np, const WCHAR *sy, int32_t ns)
{
    SaxAuditSink *s = ((SaxDtdSink *)i)->parent;
    s->seen_notation++;
    check_guest_str(s, n, nn); check_guest_str(s, p, np); check_guest_str(s, sy, ns);
    if (s->throw_on_notation) {
        s->throw_on_notation = 0;
        RaiseException(H16_EXC, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI sdt_unpEnt(void *i, const WCHAR *n, int32_t nn, const WCHAR *p, int32_t np,
                                 const WCHAR *sy, int32_t ns, const WCHAR *nt, int32_t nnt)
{
    SaxAuditSink *s = ((SaxDtdSink *)i)->parent;
    check_guest_str(s, n, nn); check_guest_str(s, p, np); check_guest_str(s, sy, ns); check_guest_str(s, nt, nnt);
    return S_OK;
}

/* ErrorHandler */
typedef struct SaxErrSink { const void *lpVtbl; SaxAuditSink *parent; } SaxErrSink;
static HRESULT WINAPI ser_qi(void *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ISAXErrorHandler)) {
        InterlockedIncrement(&((SaxErrSink *)i)->parent->refs); *p = i; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ser_ar(void *i) { return sas_addref(((SaxErrSink *)i)->parent); }
static ULONG WINAPI ser_rl(void *i) { return sas_release(((SaxErrSink *)i)->parent); }
static HRESULT WINAPI ser_err(void *i, ISAXLocatorC *loc, const WCHAR *msg, HRESULT code)
{
    SaxAuditSink *s = ((SaxErrSink *)i)->parent;
    (void)loc; (void)code;
    s->seen_fatal++;
    if (msg && !is_guest_readable_ptr(msg)) s->bad_ptrs++;
    return S_OK;
}

static const void *const kSasChVtbl[14] = {
    (void *)sas_qi, (void *)sas_addref, (void *)sas_release,
    (void *)sas_putDocLoc, (void *)sas_startDoc, (void *)sas_endDoc,
    (void *)sas_startPfx, (void *)sas_endPfx, (void *)sas_startElem,
    (void *)sas_endElem, (void *)sas_chars, (void *)sas_ignWs,
    (void *)sas_pi, (void *)sas_skipEnt
};
static const void *const kSaxLexVtbl[10] = {
    (void *)slx_qi, (void *)slx_ar, (void *)slx_rl,
    (void *)slx_startDTD, (void *)slx_endDTD, (void *)slx_ent, (void *)slx_ent,
    (void *)slx_cdata, (void *)slx_cdata, (void *)slx_comment
};
static const void *const kSaxDeclVtbl[7] = {
    (void *)sdl_qi, (void *)sdl_ar, (void *)sdl_rl,
    (void *)sdl_elemDecl, (void *)sdl_attrDecl, (void *)sdl_intEnt, (void *)sdl_extEnt
};
static const void *const kSaxDtdVtbl[5] = {
    (void *)sdt_qi, (void *)sdt_ar, (void *)sdt_rl, (void *)sdt_notDecl, (void *)sdt_unpEnt
};
static const void *const kSaxErrVtbl[6] = {
    (void *)ser_qi, (void *)ser_ar, (void *)ser_rl, (void *)ser_err, (void *)ser_err, (void *)ser_err
};

struct sax_parse_arg { ISAXXMLReaderC *rdr; VARIANT v; HRESULT hr; };
static void call_sax_parse(void *p)
{
    struct sax_parse_arg *a = (struct sax_parse_arg *)p;
    a->hr = a->rdr->lpVtbl->parse(a->rdr, a->v);
}

static void test_h16l_17_and_23_sax(void)
{
    ISAXXMLReaderC *rdr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&rdr);
    CHECK(SUCCEEDED(hr) && rdr, "H16L-17 create SAXXMLReader60");
    if (!rdr) return;

    SaxAuditSink sink;
    memset(&sink, 0, sizeof(sink));
    sink.lpVtbl = kSasChVtbl;
    sink.refs = 1;
    SaxLexSink lex = { kSaxLexVtbl, &sink };
    SaxDeclSink decl = { kSaxDeclVtbl, &sink };
    SaxDtdSink dtd = { kSaxDtdVtbl, &sink };
    SaxErrSink err = { kSaxErrVtbl, &sink };

    rdr->lpVtbl->putFeature(rdr, L"prohibit-dtd", VARIANT_FALSE);
    rdr->lpVtbl->putBaseURL(rdr, L"http://example.invalid/base.xml");
    const WCHAR *burl = NULL;
    CHECK(SUCCEEDED(rdr->lpVtbl->getBaseURL(rdr, &burl)) && is_guest_readable_ptr(burl),
          "H16L-23 SAXXMLReader::getBaseURL guest-heap ptr=%p", (const void *)burl);

    rdr->lpVtbl->putContentHandler(rdr, (IUnknown *)&sink);
    rdr->lpVtbl->putDTDHandler(rdr, (IUnknown *)&dtd);
    rdr->lpVtbl->putErrorHandler(rdr, (IUnknown *)&err);
    VARIANT vp;
    VariantInit(&vp); vp.vt = VT_UNKNOWN; vp.punkVal = (IUnknown *)&lex;
    rdr->lpVtbl->putProperty(rdr, L"http://xml.org/sax/properties/lexical-handler", vp);
    vp.punkVal = (IUnknown *)&decl;
    rdr->lpVtbl->putProperty(rdr, L"http://xml.org/sax/properties/declaration-handler", vp);

    /* Parse XML with DTD + entity + element + notation + PI + comment + NS + attrs + text */
    VARIANT vx; VariantInit(&vx);
    vx.vt = VT_BSTR;
    vx.bstrVal = SysAllocString(
        L"<!DOCTYPE root [<!ENTITY e \"val\"><!ELEMENT root ANY><!NOTATION n SYSTEM \"sys\">]>"
        L"<?pi data?><p:root xmlns:p=\"urn:t\" a=\"1\"><!-- hi -->hello</p:root>");
    hr = rdr->lpVtbl->parse(rdr, vx);
    CHECK(SUCCEEDED(hr), "H16L-17/23 SAX parse hr=0x%lx", (unsigned long)hr);
    /* Second parse without ISAXContentHandler so tt_p2_web_sax_dispatch_vb drives sax_lex->startDTD + comment */
    rdr->lpVtbl->putContentHandler(rdr, NULL);
    hr = rdr->lpVtbl->parse(rdr, vx);
    CHECK(SUCCEEDED(hr), "H16L-17 SAX DTD/lexical dispatch parse hr=0x%lx", (unsigned long)hr);
    CHECK(sink.seen_start_elem > 0 && sink.seen_chars > 0 && sink.seen_pi > 0 &&
          sink.seen_comment >= 2 && sink.seen_dtd > 0 && sink.seen_ent > 0 &&
          sink.seen_elem_decl > 0 && sink.seen_notation > 0 && sink.loc_checked > 0,
          "H16L-17/23 callbacks fired (se=%d ch=%d pi=%d cm=%d dtd=%d ent=%d ed=%d not=%d loc=%d)",
          sink.seen_start_elem, sink.seen_chars, sink.seen_pi, sink.seen_comment,
          sink.seen_dtd, sink.seen_ent, sink.seen_elem_decl, sink.seen_notation, sink.loc_checked);
    CHECK(sink.bad_ptrs == 0, "H16L-17/23 ALL SAX callback/locator strings must be guest heap (bad=%d)", sink.bad_ptrs);

    /* H16L-17: SEH unwind from notationDecl (must NOT unwind across libxml2 xmlHashScan) */
    sink.throw_on_notation = 1;
    struct sax_parse_arg parg = { rdr, vx, S_OK };
    struct seh_node sn = { 0 };
    int caught = seh_call(call_sax_parse, &parg, &sn);
    CHECK(caught == 1 && sn.code == H16_EXC, "H16L-17 SEH unwind from notationDecl caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    VariantClear(&vx);

    /* H16L-23: fatalError message string must be guest heap (not .rodata) */
    rdr->lpVtbl->putContentHandler(rdr, (IUnknown *)&sink);
    VariantInit(&vx);
    vx.vt = VT_BSTR;
    vx.bstrVal = SysAllocString(L"<bad><unclosed>");
    (void)rdr->lpVtbl->parse(rdr, vx);
    VariantClear(&vx);
    CHECK(sink.seen_fatal > 0 && sink.bad_ptrs == 0, "H16L-23 fatalError guest-heap msg (seen=%d bad=%d)", sink.seen_fatal, sink.bad_ptrs);

    rdr->lpVtbl->Release(rdr);
}

/* ============================================================================
 * 3. H16L-23: SAXAttributesObj guest-heap + concurrent UAF stress
 * ============================================================================ */
struct sax_attr_stress {
    IMXAttributesC *mx;
    ISAXAttributesC *sa;
    volatile LONG stop;
    volatile LONG bad_ptrs;
    volatile LONG reads;
};

static DWORD WINAPI sax_attr_mutator(void *arg)
{
    struct sax_attr_stress *st = (struct sax_attr_stress *)arg;
    BSTR u = SysAllocString(L"urn:test"), l = SysAllocString(L"attr");
    BSTR q = SysAllocString(L"p:attr"), t = SysAllocString(L"CDATA");
    BSTR v1 = SysAllocString(L"value-alpha-0123456789abcdef0123456789");
    BSTR v2 = SysAllocString(L"value-beta-zyxwvutsrqponmlkjihgfedcba");
    for (int i = 0; i < 200; i++) {
        st->mx->lpVtbl->addAttribute(st->mx, u, l, q, t, (i & 1) ? v1 : v2);
        if ((i % 7) == 6) st->mx->lpVtbl->clear(st->mx);
    }
    InterlockedExchange(&st->stop, 1);
    SysFreeString(u); SysFreeString(l); SysFreeString(q); SysFreeString(t); SysFreeString(v1); SysFreeString(v2);
    return 0;
}

static void test_h16l_23_sax_attrs(void)
{
    IMXAttributesC *mx = NULL;
    ISAXAttributesC *sa = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SAXAttributes60, NULL, CLSCTX_INPROC_SERVER, &kIID_IMXAttributes, (void **)&mx);
    CHECK(SUCCEEDED(hr) && mx, "H16L-23 create SAXAttributes60");
    if (!mx) return;
    hr = mx->lpVtbl->QueryInterface(mx, &kIID_ISAXAttributes, (void **)&sa);
    CHECK(SUCCEEDED(hr) && sa, "H16L-23 QI ISAXAttributes");
    if (sa) {
        BSTR u = SysAllocString(L"urn:a"), l = SysAllocString(L"k"), q = SysAllocString(L"k"),
             t = SysAllocString(L"CDATA"), v = SysAllocString(L"val0123456789abcdef0123456789");
        CHECK(SUCCEEDED(mx->lpVtbl->addAttribute(mx, u, l, q, t, v)), "H16L-23 addAttribute");
        const WCHAR *pu = NULL, *pl = NULL, *pq = NULL, *pt = NULL, *pv = NULL;
        int32_t nu = 0, nl = 0, nq = 0, nt = 0, nv = 0;
        CHECK(SUCCEEDED(sa->lpVtbl->getName(sa, 0, &pu, &nu, &pl, &nl, &pq, &nq)), "H16L-23 getName");
        CHECK(SUCCEEDED(sa->lpVtbl->getType(sa, 0, &pt, &nt)), "H16L-23 getType");
        CHECK(SUCCEEDED(sa->lpVtbl->getValue(sa, 0, &pv, &nv)), "H16L-23 getValue");
        CHECK(is_guest_readable_ptr(pu) && is_guest_readable_ptr(pl) && is_guest_readable_ptr(pq) &&
              is_guest_readable_ptr(pt) && is_guest_readable_ptr(pv),
              "H16L-23 SAXAttributes strings must be guest heap (u=%p v=%p)", (const void *)pu, (const void *)pv);
        /* Verify returned pointer remains valid even after clear() + 200 addAttribute() reallocations */
        mx->lpVtbl->clear(mx);
        for (int i = 0; i < 40; i++) mx->lpVtbl->addAttribute(mx, u, l, q, t, v);
        CHECK(nv == 29 && pv[0] == L'v' && pv[28] == L'9', "H16L-23 SAXAttributes pointer stays valid after clear+realloc");

        /* Concurrent reader + mutator stress */
        struct sax_attr_stress st = { mx, sa, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, sax_attr_mutator, &st, 0, NULL);
        CHECK(th != NULL, "H16L-23 CreateThread");
        if (th) {
            while (!InterlockedCompareExchange(&st.stop, 0, 0)) {
                const WCHAR *p = NULL; int32_t n = 0;
                if (SUCCEEDED(sa->lpVtbl->getValue(sa, 0, &p, &n)) && n > 0) {
                    if (!is_guest_readable_ptr(p) || p[0] != L'v' || p[n - 1] == 0)
                        InterlockedIncrement(&st.bad_ptrs);
                    InterlockedIncrement(&st.reads);
                }
            }
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CHECK(st.bad_ptrs == 0, "H16L-23 concurrent SAXAttributes stress bad_ptrs=%ld", (long)st.bad_ptrs);
        SysFreeString(u); SysFreeString(l); SysFreeString(q); SysFreeString(t); SysFreeString(v);
        sa->lpVtbl->Release(sa);
    }
    mx->lpVtbl->Release(mx);
}

/* ============================================================================
 * 4. H16L-23: MXWriter::flush & HTMLDocument::Save & AboutProtocol & ActiveScript guest-heap
 * ============================================================================ */
typedef struct AuditStream {
    const IStreamVtbl *lpVtbl;
    volatile LONG refs;
    int writes;
    int bad_ptrs;
} AuditStream;

static HRESULT WINAPI astm_qi(IStream *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((AuditStream *)i)->refs);
        *p = i;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI astm_ar(IStream *i) { return (ULONG)InterlockedIncrement(&((AuditStream *)i)->refs); }
static ULONG WINAPI astm_rl(IStream *i) { return (ULONG)InterlockedDecrement(&((AuditStream *)i)->refs); }
static HRESULT WINAPI astm_read(IStream *i, void *pv, ULONG cb, ULONG *pcb) { (void)i;(void)pv;(void)cb; if (pcb) *pcb = 0; return S_FALSE; }
static HRESULT WINAPI astm_write(IStream *i, const void *pv, ULONG cb, ULONG *pcb)
{
    AuditStream *s = (AuditStream *)i;
    s->writes++;
    if (cb > 0 && !is_guest_readable_ptr(pv)) s->bad_ptrs++;
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT WINAPI astm_seek(IStream *i, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np) { (void)i;(void)d;(void)o; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT WINAPI astm_setsize(IStream *i, ULARGE_INTEGER s) { (void)i;(void)s; return S_OK; }
static HRESULT WINAPI astm_copyto(IStream *i, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i;(void)p;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI astm_commit(IStream *i, DWORD f) { (void)i;(void)f; return S_OK; }
static HRESULT WINAPI astm_revert(IStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI astm_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i;(void)o;(void)c;(void)t; return S_OK; }
static HRESULT WINAPI astm_stat(IStream *i, STATSTG *ps, DWORD f) { (void)i;(void)f; if (ps) memset(ps, 0, sizeof(*ps)); return S_OK; }
static HRESULT WINAPI astm_clone(IStream *i, IStream **pp) { (void)i;(void)pp; return E_NOTIMPL; }
static const IStreamVtbl kAuditStreamVtbl = {
    astm_qi, astm_ar, astm_rl, astm_read, astm_write, astm_seek, astm_setsize,
    astm_copyto, astm_commit, astm_revert, astm_lock, astm_lock, astm_stat, astm_clone
};

typedef struct AuditProtSink {
    const IInternetProtocolSinkVtbl *lpVtbl;
    volatile LONG refs;
    int prog_calls;
    int bad_ptrs;
} AuditProtSink;
static HRESULT WINAPI aps_qi(IInternetProtocolSink *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IInternetProtocolSink)) {
        InterlockedIncrement(&((AuditProtSink *)i)->refs);
        *p = i;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI aps_ar(IInternetProtocolSink *i) { return (ULONG)InterlockedIncrement(&((AuditProtSink *)i)->refs); }
static ULONG WINAPI aps_rl(IInternetProtocolSink *i) { return (ULONG)InterlockedDecrement(&((AuditProtSink *)i)->refs); }
static HRESULT WINAPI aps_switch(IInternetProtocolSink *i, PROTOCOLDATA *pd) { (void)i;(void)pd; return S_OK; }
static HRESULT WINAPI aps_prog(IInternetProtocolSink *i, ULONG st, LPCWSTR txt)
{
    AuditProtSink *s = (AuditProtSink *)i;
    (void)st;
    s->prog_calls++;
    if (txt && !is_guest_readable_ptr(txt)) s->bad_ptrs++;
    return S_OK;
}
static HRESULT WINAPI aps_data(IInternetProtocolSink *i, DWORD f, ULONG p, ULONG m) { (void)i;(void)f;(void)p;(void)m; return S_OK; }
static HRESULT WINAPI aps_res(IInternetProtocolSink *i, HRESULT hr, DWORD e, LPCWSTR txt)
{
    AuditProtSink *s = (AuditProtSink *)i;
    (void)hr;(void)e;
    if (txt && !is_guest_readable_ptr(txt)) s->bad_ptrs++;
    return S_OK;
}
static const IInternetProtocolSinkVtbl kAuditProtSinkVtbl = {
    aps_qi, aps_ar, aps_rl, aps_switch, aps_prog, aps_data, aps_res
};

typedef struct AuditScriptSite {
    const IActiveScriptSiteVtbl *lpVtbl;
    volatile LONG refs;
    int item_calls;
    int bad_ptrs;
    IDispatch *item_obj;
} AuditScriptSite;
static HRESULT WINAPI ass_qi(IActiveScriptSite *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IActiveScriptSite)) {
        InterlockedIncrement(&((AuditScriptSite *)i)->refs);
        *p = i;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ass_ar(IActiveScriptSite *i) { return (ULONG)InterlockedIncrement(&((AuditScriptSite *)i)->refs); }
static ULONG WINAPI ass_rl(IActiveScriptSite *i) { return (ULONG)InterlockedDecrement(&((AuditScriptSite *)i)->refs); }
static HRESULT WINAPI ass_lcid(IActiveScriptSite *i, LCID *l) { (void)i; if (l) *l = 0x0409; return S_OK; }
static HRESULT WINAPI ass_item(IActiveScriptSite *i, LPCOLESTR name, DWORD mask, IUnknown **ppu, ITypeInfo **ppt)
{
    AuditScriptSite *s = (AuditScriptSite *)i;
    s->item_calls++;
    if (name && !is_guest_readable_ptr(name)) s->bad_ptrs++;
    if (ppt) *ppt = NULL;
    if ((mask & SCRIPTINFO_IUNKNOWN) && ppu) {
        if (s->item_obj) { s->item_obj->lpVtbl->AddRef(s->item_obj); *ppu = (IUnknown *)s->item_obj; return S_OK; }
        *ppu = NULL;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI ass_docver(IActiveScriptSite *i, BSTR *b) { (void)i;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI ass_term(IActiveScriptSite *i, const VARIANT *v, const EXCEPINFO *e) { (void)i;(void)v;(void)e; return S_OK; }
static HRESULT WINAPI ass_state(IActiveScriptSite *i, SCRIPTSTATE s) { (void)i;(void)s; return S_OK; }
static HRESULT WINAPI ass_err(IActiveScriptSite *i, IActiveScriptError *e) { (void)i;(void)e; return S_OK; }
static HRESULT WINAPI ass_enter(IActiveScriptSite *i) { (void)i; return S_OK; }
static HRESULT WINAPI ass_leave(IActiveScriptSite *i) { (void)i; return S_OK; }
static const IActiveScriptSiteVtbl kAuditScriptSiteVtbl = {
    ass_qi, ass_ar, ass_rl, ass_lcid, ass_item, ass_docver, ass_term, ass_state, ass_err, ass_enter, ass_leave
};

static void test_h16l_23_streams_and_proto(void)
{
    /* 4a. MXXMLWriter60::flush -> IStream::Write guest heap (both UTF-16 BOM and body) */
    IMXWriterC *wr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MXXMLWriter60, NULL, CLSCTX_INPROC_SERVER, &kIID_IMXWriter, (void **)&wr);
    CHECK(SUCCEEDED(hr) && wr, "H16L-23 create MXXMLWriter60");
    if (wr) {
        AuditStream stm = { &kAuditStreamVtbl, 1, 0, 0 };
        VARIANT vout; VariantInit(&vout); vout.vt = VT_UNKNOWN; vout.punkVal = (IUnknown *)&stm;
        wr->lpVtbl->put_output(wr, vout);
        BSTR enc = SysAllocString(L"UTF-16");
        wr->lpVtbl->put_encoding(wr, enc);
        SysFreeString(enc);
        wr->lpVtbl->put_byteOrderMark(wr, VARIANT_TRUE);
        /* Trigger output via ISAXContentHandler::startDocument + characters + flush */
        typedef struct { const void *const *lpVtbl; } RawObj;
        RawObj *ch = NULL;
        if (SUCCEEDED(wr->lpVtbl->QueryInterface(wr, &kIID_ISAXContentHandler, (void **)&ch)) && ch) {
            typedef HRESULT (WINAPI *sd_fn)(void *);
            typedef HRESULT (WINAPI *ch_fn)(void *, const WCHAR *, int32_t);
            ((sd_fn)ch->lpVtbl[4])(ch);
            ((ch_fn)ch->lpVtbl[10])(ch, L"hello", 5);
            ((IUnknown *)ch)->lpVtbl->Release((IUnknown *)ch);
        }
        wr->lpVtbl->flush(wr);
        CHECK(stm.writes >= 2 && stm.bad_ptrs == 0,
              "H16L-23 MXWriter::flush guest-heap buffers (writes=%d bad=%d)", stm.writes, stm.bad_ptrs);
        wr->lpVtbl->Release(wr);
    }

    /* 4b. HTMLDocument::IPersistStreamInit::Save -> IStream::Write guest heap */
    IPersistStreamInit *psi = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStreamInit, (void **)&psi);
    CHECK(SUCCEEDED(hr) && psi, "H16L-23 create HTMLDocument IPersistStreamInit");
    if (psi) {
        psi->lpVtbl->InitNew(psi);
        AuditStream stm = { &kAuditStreamVtbl, 1, 0, 0 };
        hr = psi->lpVtbl->Save(psi, (IStream *)&stm, TRUE);
        CHECK(SUCCEEDED(hr) && stm.writes > 0 && stm.bad_ptrs == 0,
              "H16L-23 HTMLDocument::Save guest-heap buffer (hr=0x%lx w=%d bad=%d)", (unsigned long)hr, stm.writes, stm.bad_ptrs);
        psi->lpVtbl->Release(psi);
    }

    /* 4c. AboutProtocol::Start -> ReportProgress guest-heap MIME string */
    IInternetProtocol *prot = NULL;
    hr = CoCreateInstance(&kCLSID_AboutProtocol, NULL, CLSCTX_INPROC_SERVER, &kIID_IInternetProtocol, (void **)&prot);
    CHECK(SUCCEEDED(hr) && prot, "H16L-23 create AboutProtocol");
    if (prot) {
        AuditProtSink sink = { &kAuditProtSinkVtbl, 1, 0, 0 };
        hr = prot->lpVtbl->Start(prot, L"about:blank", (IInternetProtocolSink *)&sink, NULL, 0, 0);
        CHECK(SUCCEEDED(hr) && sink.prog_calls > 0 && sink.bad_ptrs == 0,
              "H16L-23 AboutProtocol::Start guest-heap ReportProgress (p=%d bad=%d)", sink.prog_calls, sink.bad_ptrs);
        prot->lpVtbl->Release(prot);
    }

    /* 4d. ActiveScript::AddNamedItem -> GetItemInfo guest-heap name */
    IActiveScript *as = NULL;
    hr = CoCreateInstance(&kCLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(SUCCEEDED(hr) && as, "H16L-23 create VBScript");
    if (as) {
        AuditScriptSite site = { &kAuditScriptSiteVtbl, 1, 0, 0, NULL };
        as->lpVtbl->SetScriptSite(as, (IActiveScriptSite *)&site);
        hr = as->lpVtbl->AddNamedItem(as, L"HostItem", SCRIPTITEM_ISVISIBLE | SCRIPTITEM_GLOBALMEMBERS);
        CHECK(SUCCEEDED(hr) && site.item_calls > 0 && site.bad_ptrs == 0,
              "H16L-23 ActiveScript GetItemInfo guest-heap name (c=%d bad=%d)", site.item_calls, site.bad_ptrs);
        as->lpVtbl->Close(as);
        as->lpVtbl->Release(as);
    }
}

/* ============================================================================
 * 5. H16L-20: HTMLDocument GetCurMoniker/GetClientSite/Advise/EnumConnections
 * ============================================================================ */
typedef struct HostileDocPeer {
    const void *lpVtbl;
    volatile LONG refs;
    void *protect_page;
    int protect_on_addref;
    int protect_on_qi;
} HostileDocPeer;

static HRESULT WINAPI hdp_qi(void *i, REFIID r, void **p)
{
    HostileDocPeer *h = (HostileDocPeer *)i;
    if (h->protect_on_qi && h->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(h->protect_page, 4096, PAGE_NOACCESS, &oldp);
        h->protect_on_qi = 0;
    }
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) ||
        IsEqualIID(r, &kIID_IPropertyNotifySink) || IsEqualIID(r, &IID_IMoniker)) {
        InterlockedIncrement(&h->refs);
        *p = h;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hdp_ar(void *i)
{
    HostileDocPeer *h = (HostileDocPeer *)i;
    if (h->protect_on_addref && h->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(h->protect_page, 4096, PAGE_NOACCESS, &oldp);
        h->protect_on_addref = 0;
    }
    return (ULONG)InterlockedIncrement(&h->refs);
}
static ULONG WINAPI hdp_rl(void *i) { return (ULONG)InterlockedDecrement(&((HostileDocPeer *)i)->refs); }
static HRESULT WINAPI hdp_stub(void *i) { (void)i; return E_NOTIMPL; }
static const void *const kHostileDocPeerVtbl[24] = {
    (void *)hdp_qi, (void *)hdp_ar, (void *)hdp_rl,
    (void *)hdp_stub, (void *)hdp_stub, (void *)hdp_stub, (void *)hdp_stub,
    (void *)hdp_stub, (void *)hdp_stub, (void *)hdp_stub, (void *)hdp_stub,
    (void *)hdp_stub, (void *)hdp_stub, (void *)hdp_stub, (void *)hdp_stub,
    (void *)hdp_stub, (void *)hdp_stub, (void *)hdp_stub, (void *)hdp_stub,
    (void *)hdp_stub, (void *)hdp_stub, (void *)hdp_stub, (void *)hdp_stub,
    (void *)hdp_stub
};

static void test_h16l_20(void)
{
    void *page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(page != NULL, "H16L-20 VirtualAlloc");
    if (!page) return;
    DWORD oldp = 0;

    IOleObject *oo = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&oo);
    CHECK(SUCCEEDED(hr) && oo, "H16L-20 create HTMLDocument");
    if (oo) {
        /* 5a. IOleObject::GetClientSite post-AppCall poke */
        HostileDocPeer cs = { kHostileDocPeerVtbl, 1, page, 0, 0 };
        CHECK(SUCCEEDED(oo->lpVtbl->SetClientSite(oo, (IOleClientSite *)&cs)), "H16L-20 SetClientSite");
        cs.protect_on_addref = 1;
        hr = oo->lpVtbl->GetClientSite(oo, (IOleClientSite **)page);
        VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
        CHECK(hr == E_POINTER, "H16L-20 GetClientSite post-AppCall poke hr=0x%lx", (unsigned long)hr);
        oo->lpVtbl->SetClientSite(oo, NULL);
        CHECK(cs.refs == 1, "H16L-20 client site refs balanced (%ld)", (long)cs.refs);

        /* 5b. ConnPointSub::Advise & PropNotifyConnPointSub::Advise & EnumConnections::Next */
        IConnectionPointContainer *cpc = NULL;
        hr = oo->lpVtbl->QueryInterface(oo, &kIID_IConnectionPointContainer, (void **)&cpc);
        CHECK(SUCCEEDED(hr) && cpc, "H16L-20 QI IConnectionPointContainer");
        if (cpc) {
            IConnectionPoint *cp = NULL;
            if (SUCCEEDED(cpc->lpVtbl->FindConnectionPoint(cpc, &IID_IDispatch, &cp)) && cp) {
                HostileDocPeer sk = { kHostileDocPeerVtbl, 1, page, 0, 1 };
                hr = cp->lpVtbl->Advise(cp, (IUnknown *)&sk, (DWORD *)page);
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                CHECK(hr == E_POINTER && sk.refs == 1, "H16L-20 ConnPoint::Advise poke+no-leak hr=0x%lx refs=%ld",
                      (unsigned long)hr, (long)sk.refs);

                /* Advise cleanly, then test EnumConnections::Next post-AppCall poke */
                DWORD ck = 0;
                CHECK(SUCCEEDED(cp->lpVtbl->Advise(cp, (IUnknown *)&sk, &ck)) && ck != 0, "H16L-20 Advise clean");
                IEnumConnections *ec = NULL;
                if (SUCCEEDED(cp->lpVtbl->EnumConnections(cp, &ec)) && ec) {
                    sk.protect_on_addref = 1;
                    ULONG fetched = 0;
                    hr = ec->lpVtbl->Next(ec, 1, (CONNECTDATA *)page, &fetched);
                    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                    CHECK(hr == E_POINTER, "H16L-20 EnumConnections::Next poke hr=0x%lx", (unsigned long)hr);
                    ec->lpVtbl->Release(ec);
                }
                cp->lpVtbl->Unadvise(cp, ck);
                CHECK(sk.refs == 1, "H16L-20 sink refs balanced after EnumConnections (%ld)", (long)sk.refs);
                cp->lpVtbl->Release(cp);
            }
            cp = NULL;
            if (SUCCEEDED(cpc->lpVtbl->FindConnectionPoint(cpc, &kIID_IPropertyNotifySink, &cp)) && cp) {
                HostileDocPeer pns = { kHostileDocPeerVtbl, 1, page, 0, 1 };
                hr = cp->lpVtbl->Advise(cp, (IUnknown *)&pns, (DWORD *)page);
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                CHECK(hr == E_POINTER && pns.refs == 1, "H16L-20 PropNotify::Advise poke+no-leak hr=0x%lx refs=%ld",
                      (unsigned long)hr, (long)pns.refs);
                cp->lpVtbl->Release(cp);
            }
            cpc->lpVtbl->Release(cpc);
        }
        oo->lpVtbl->Release(oo);
    }

    /* 5c. CUri GetSizeMax & GetMarshalSizeMax smoke */
    IPersistStream *cps = NULL;
    hr = CoCreateInstance(&kCLSID_CUri, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&cps);
    CHECK(SUCCEEDED(hr) && cps, "H16L-20 create CUri");
    if (cps) {
        ULARGE_INTEGER sz = { .QuadPart = 0 };
        CHECK(SUCCEEDED(cps->lpVtbl->GetSizeMax(cps, &sz)) && sz.QuadPart == 34, "H16L-20 CUri::GetSizeMax");
        IMarshal *cm = NULL;
        if (SUCCEEDED(cps->lpVtbl->QueryInterface(cps, &IID_IMarshal, (void **)&cm)) && cm) {
            DWORD msz = 0;
            CHECK(SUCCEEDED(cm->lpVtbl->GetMarshalSizeMax(cm, &IID_IUnknown, NULL, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL, &msz)) && msz == 42,
                  "H16L-20 CUri::GetMarshalSizeMax (%lu)", (unsigned long)msz);
            cm->lpVtbl->Release(cm);
        }
        cps->lpVtbl->Release(cps);
    }
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ============================================================================
 * 6. H16L-21: Multi-dim SAFEARRAY rgsabound[1..cDims-1] page-boundary probe
 * ============================================================================ */
typedef struct BadArrHost {
    const IDispatchVtbl *lpVtbl;
    volatile LONG refs;
    SAFEARRAY *bad_sa;
} BadArrHost;

static HRESULT WINAPI bah_qi(IDispatch *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((BadArrHost *)i)->refs);
        *p = i;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bah_ar(IDispatch *i) { return (ULONG)InterlockedIncrement(&((BadArrHost *)i)->refs); }
static ULONG WINAPI bah_rl(IDispatch *i) { return (ULONG)InterlockedDecrement(&((BadArrHost *)i)->refs); }
static HRESULT WINAPI bah_tic(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI bah_ti(IDispatch *i, UINT u, LCID l, ITypeInfo **t) { (void)i;(void)u;(void)l;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI bah_ids(IDispatch *i, REFIID r, LPOLESTR *nm, UINT c, LCID l, DISPID *id)
{
    (void)i;(void)r;(void)l;
    if (c >= 1 && nm && nm[0] && _wcsicmp(nm[0], L"badArr") == 0) { id[0] = 1; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI bah_inv(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r;(void)l;(void)f;(void)dp;(void)ei;(void)ae;
    BadArrHost *h = (BadArrHost *)i;
    if (id == 1 && res) {
        VariantInit(res);
        res->vt = VT_ARRAY | VT_VARIANT;
        res->parray = h->bad_sa;
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static const IDispatchVtbl kBadArrHostVtbl = { bah_qi, bah_ar, bah_rl, bah_tic, bah_ti, bah_ids, bah_inv };

static void test_h16l_21(void)
{
    /* 2 pages: page0 RW, page1 NOACCESS. SAFEARRAY header sits right at end of page0 so rgsabound[1..3] are on page1! */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "H16L-21 VirtualAlloc 2 pages");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "H16L-21 VirtualProtect page1 NOACCESS");

    VARIANT elem_buf[4];
    memset(elem_buf, 0, sizeof(elem_buf));
    SAFEARRAY *bad_sa = (SAFEARRAY *)(pages + 4096 - sizeof(SAFEARRAY));
    memset(bad_sa, 0, sizeof(SAFEARRAY));
    bad_sa->cDims = 4;
    bad_sa->fFeatures = FADF_VARIANT | FADF_STATIC;
    bad_sa->cbElements = sizeof(VARIANT);
    bad_sa->pvData = elem_buf;
    bad_sa->rgsabound[0].cElements = 2;
    bad_sa->rgsabound[0].lLbound = 0;

    IActiveScript *as = NULL;
    IActiveScriptParse *asp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(SUCCEEDED(hr) && as, "H16L-21 create VBScript");
    if (as) {
        hr = as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse, (void **)&asp);
        if (SUCCEEDED(hr) && asp) {
            BadArrHost host = { &kBadArrHostVtbl, 1, bad_sa };
            AuditScriptSite site = { &kAuditScriptSiteVtbl, 1, 0, 0, (IDispatch *)&host };
            as->lpVtbl->SetScriptSite(as, (IActiveScriptSite *)&site);
            asp->lpVtbl->InitNew(asp);
            as->lpVtbl->AddNamedItem(as, L"host", SCRIPTITEM_ISVISIBLE | SCRIPTITEM_GLOBALMEMBERS);
            as->lpVtbl->SetScriptState(as, SCRIPTSTATE_STARTED);

            /* 6a. VBScript For Each over page-boundary multi-dim SAFEARRAY (must NOT SIGSEGV!) */
            EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
            hr = asp->lpVtbl->ParseScriptText(asp,
                L"On Error Resume Next\r\n"
                L"For Each x In host.badArr\r\nNext\r\n",
                NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
            CHECK(SUCCEEDED(hr), "H16L-21 VBScript For Each multi-dim SAFEARRAY probe survived hr=0x%lx", (unsigned long)hr);

            /* 6b. VBScript ReDim Preserve on page-boundary multi-dim SAFEARRAY (must NOT SIGSEGV!) */
            memset(&ei, 0, sizeof(ei));
            hr = asp->lpVtbl->ParseScriptText(asp,
                L"On Error Resume Next\r\n"
                L"Dim a\r\n"
                L"a = host.badArr\r\n"
                L"ReDim Preserve a(1, 1, 1, 2)\r\n",
                NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
            CHECK(SUCCEEDED(hr), "H16L-21 VBScript ReDim Preserve multi-dim SAFEARRAY probe survived hr=0x%lx", (unsigned long)hr);

            asp->lpVtbl->Release(asp);
        }
        as->lpVtbl->Close(as);
        as->lpVtbl->Release(as);
    }
    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ============================================================================
 * 7. H16L-22: Unprobed guest FUNCDESC/TYPEATTR + ScriptControl post-AppCall poke
 * ============================================================================ */
typedef struct MockTypeInfo {
    const ITypeInfoVtbl *lpVtbl;
    volatile LONG refs;
    void *noaccess_page;
    void *protect_out_page;
    int bad_typeattr;
    int bad_funcdesc;
    int protect_in_getnames;
    int protect_in_gettypeattr;
    TYPEATTR good_ta;
    FUNCDESC good_fd;
    int rel_ta_calls;
    int rel_fd_calls;
} MockTypeInfo;

static HRESULT WINAPI mti_qi(ITypeInfo *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ITypeInfo)) {
        InterlockedIncrement(&((MockTypeInfo *)i)->refs); *p = i; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mti_ar(ITypeInfo *i) { return (ULONG)InterlockedIncrement(&((MockTypeInfo *)i)->refs); }
static ULONG WINAPI mti_rl(ITypeInfo *i) { return (ULONG)InterlockedDecrement(&((MockTypeInfo *)i)->refs); }
static HRESULT WINAPI mti_getta(ITypeInfo *i, TYPEATTR **pp)
{
    MockTypeInfo *m = (MockTypeInfo *)i;
    if (m->protect_in_gettypeattr && m->protect_out_page) {
        DWORD oldp = 0; VirtualProtect(m->protect_out_page, 4096, PAGE_NOACCESS, &oldp);
        m->protect_in_gettypeattr = 0;
    }
    *pp = m->bad_typeattr ? (TYPEATTR *)m->noaccess_page : &m->good_ta;
    return S_OK;
}
static HRESULT WINAPI mti_gettc(ITypeInfo *i, ITypeComp **pp) { (void)i;(void)pp; return E_NOTIMPL; }
static HRESULT WINAPI mti_getfd(ITypeInfo *i, UINT idx, FUNCDESC **pp)
{
    MockTypeInfo *m = (MockTypeInfo *)i;
    if (idx != 0) return TYPE_E_ELEMENTNOTFOUND;
    *pp = m->bad_funcdesc ? (FUNCDESC *)m->noaccess_page : &m->good_fd;
    return S_OK;
}
static HRESULT WINAPI mti_getvd(ITypeInfo *i, UINT idx, VARDESC **pp) { (void)i;(void)idx;(void)pp; return E_NOTIMPL; }
static HRESULT WINAPI mti_getnames(ITypeInfo *i, MEMBERID memid, BSTR *rg, UINT maxn, UINT *got)
{
    MockTypeInfo *m = (MockTypeInfo *)i;
    (void)memid;
    if (m->protect_in_getnames && m->protect_out_page) {
        DWORD oldp = 0; VirtualProtect(m->protect_out_page, 4096, PAGE_NOACCESS, &oldp);
        m->protect_in_getnames = 0;
    }
    if (maxn >= 1) { rg[0] = SysAllocString(L"Foo"); *got = 1; } else *got = 0;
    return S_OK;
}
static HRESULT WINAPI mti_stub(void *i) { (void)i; return E_NOTIMPL; }
static void WINAPI mti_relta(ITypeInfo *i, TYPEATTR *ta) { (void)ta; ((MockTypeInfo *)i)->rel_ta_calls++; }
static void WINAPI mti_relfd(ITypeInfo *i, FUNCDESC *fd) { (void)fd; ((MockTypeInfo *)i)->rel_fd_calls++; }
static void WINAPI mti_relvd(ITypeInfo *i, VARDESC *vd) { (void)i;(void)vd; }

static const ITypeInfoVtbl kMockTypeInfoVtbl = {
    mti_qi, mti_ar, mti_rl, mti_getta, mti_gettc, mti_getfd, mti_getvd, mti_getnames,
    (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub,
    (void *)mti_stub, (void *)mti_stub, (void *)mti_stub, (void *)mti_stub,
    (void *)mti_stub, (void *)mti_stub, (void *)mti_stub,
    mti_relta, mti_relfd, mti_relvd
};

typedef struct MockCodeDisp { const IDispatchVtbl *lpVtbl; volatile LONG refs; MockTypeInfo *ti; } MockCodeDisp;
static HRESULT WINAPI mcd_qi(IDispatch *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { InterlockedIncrement(&((MockCodeDisp *)i)->refs); *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mcd_ar(IDispatch *i) { return (ULONG)InterlockedIncrement(&((MockCodeDisp *)i)->refs); }
static ULONG WINAPI mcd_rl(IDispatch *i) { return (ULONG)InterlockedDecrement(&((MockCodeDisp *)i)->refs); }
static HRESULT WINAPI mcd_tic(IDispatch *i, UINT *n) { (void)i; *n = 1; return S_OK; }
static HRESULT WINAPI mcd_ti(IDispatch *i, UINT u, LCID l, ITypeInfo **pp)
{
    (void)u;(void)l;
    MockTypeInfo *ti = ((MockCodeDisp *)i)->ti;
    ti->lpVtbl->AddRef((ITypeInfo *)ti);
    *pp = (ITypeInfo *)ti;
    return S_OK;
}
static HRESULT WINAPI mcd_ids(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)i;(void)r;(void)n;(void)c;(void)l;(void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI mcd_inv(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *d, VARIANT *res, EXCEPINFO *e, UINT *a) { (void)i;(void)id;(void)r;(void)l;(void)f;(void)d;(void)res;(void)e;(void)a; return DISP_E_MEMBERNOTFOUND; }
static const IDispatchVtbl kMockCodeDispVtbl = { mcd_qi, mcd_ar, mcd_rl, mcd_tic, mcd_ti, mcd_ids, mcd_inv };

typedef struct MockScriptParse {
    const void *lpVtbl;
    struct MockScriptEng *eng;
} MockScriptParse;

typedef struct MockScriptEng {
    const IActiveScriptVtbl *lpVtbl;
    volatile LONG refs;
    SCRIPTSTATE state;
    MockCodeDisp *disp;
    MockScriptParse parse;
    void *protect_out_page;
    int protect_in_getstate;
    int protect_in_additem;
    int bad_item_ptrs;
} MockScriptEng;

static HRESULT WINAPI mse_qi(IActiveScript *i, REFIID r, void **p)
{
    MockScriptEng *e = (MockScriptEng *)i;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IActiveScript)) { InterlockedIncrement(&e->refs); *p = e; return S_OK; }
    if (IsEqualIID(r, &IID_IActiveScriptParse)) { InterlockedIncrement(&e->refs); *p = &e->parse; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI msp_qi(void *i, REFIID r, void **p) { return mse_qi((IActiveScript *)((MockScriptParse *)i)->eng, r, p); }
static ULONG WINAPI msp_ar(void *i) { return (ULONG)InterlockedIncrement(&((MockScriptParse *)i)->eng->refs); }
static ULONG WINAPI msp_rl(void *i) { return (ULONG)InterlockedDecrement(&((MockScriptParse *)i)->eng->refs); }
static HRESULT WINAPI msp_init(void *i) { (void)i; return S_OK; }
static HRESULT WINAPI msp_addlet(void *i, LPCOLESTR a, LPCOLESTR b, LPCOLESTR c, LPCOLESTR d, LPCOLESTR e, LPCOLESTR f, DWORD_PTR g, ULONG h, DWORD j, BSTR *k)
{ (void)i;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)j;(void)k; return E_NOTIMPL; }
static HRESULT WINAPI msp_parse(void *i, LPCOLESTR a, LPCOLESTR b, IUnknown *c, LPCOLESTR d, DWORD_PTR e, ULONG f, DWORD g, VARIANT *h, EXCEPINFO *j)
{ (void)i;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)j; return S_OK; }
static const void *const kMockScriptParseVtbl[6] = {
    (void *)msp_qi, (void *)msp_ar, (void *)msp_rl, (void *)msp_init, (void *)msp_addlet, (void *)msp_parse
};
static ULONG WINAPI mse_ar(IActiveScript *i) { return (ULONG)InterlockedIncrement(&((MockScriptEng *)i)->refs); }
static ULONG WINAPI mse_rl(IActiveScript *i) { return (ULONG)InterlockedDecrement(&((MockScriptEng *)i)->refs); }
static HRESULT WINAPI mse_setsite(IActiveScript *i, IActiveScriptSite *s) { (void)i;(void)s; return S_OK; }
static HRESULT WINAPI mse_getsite(IActiveScript *i, REFIID r, void **p) { (void)i;(void)r;(void)p; return E_NOINTERFACE; }
static HRESULT WINAPI mse_setstate(IActiveScript *i, SCRIPTSTATE s) { ((MockScriptEng *)i)->state = s; return S_OK; }
static HRESULT WINAPI mse_getstate(IActiveScript *i, SCRIPTSTATE *ps)
{
    MockScriptEng *e = (MockScriptEng *)i;
    if (e->protect_in_getstate && e->protect_out_page) {
        DWORD oldp = 0; VirtualProtect(e->protect_out_page, 4096, PAGE_NOACCESS, &oldp);
        e->protect_in_getstate = 0;
    }
    *ps = e->state;
    return S_OK;
}
static HRESULT WINAPI mse_close(IActiveScript *i) { ((MockScriptEng *)i)->state = SCRIPTSTATE_CLOSED; return S_OK; }
static HRESULT WINAPI mse_additem(IActiveScript *i, LPCOLESTR name, DWORD fl)
{
    MockScriptEng *e = (MockScriptEng *)i;
    (void)fl;
    if (name && !is_guest_readable_ptr(name)) e->bad_item_ptrs++;
    if (e->protect_in_additem && e->protect_out_page) {
        DWORD oldp = 0; VirtualProtect(e->protect_out_page, 4096, PAGE_NOACCESS, &oldp);
        e->protect_in_additem = 0;
    }
    return S_OK;
}
static HRESULT WINAPI mse_addtl(IActiveScript *i, REFGUID g, DWORD a, DWORD b, DWORD c) { (void)i;(void)g;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI mse_getdisp(IActiveScript *i, LPCOLESTR n, IDispatch **pp)
{
    (void)n;
    MockScriptEng *e = (MockScriptEng *)i;
    e->disp->lpVtbl->AddRef((IDispatch *)e->disp);
    *pp = (IDispatch *)e->disp;
    return S_OK;
}
static HRESULT WINAPI mse_getcurtid(IActiveScript *i, SCRIPTTHREADID *s) { (void)i; if (s) *s = 1; return S_OK; }
static HRESULT WINAPI mse_gettid(IActiveScript *i, DWORD w, SCRIPTTHREADID *s) { (void)i;(void)w; if (s) *s = 1; return S_OK; }
static HRESULT WINAPI mse_gettidstate(IActiveScript *i, SCRIPTTHREADID s, SCRIPTTHREADSTATE *st) { (void)i;(void)s; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI mse_intr(IActiveScript *i, SCRIPTTHREADID s, const EXCEPINFO *e, DWORD f) { (void)i;(void)s;(void)e;(void)f; return S_OK; }
static HRESULT WINAPI mse_clone(IActiveScript *i, IActiveScript **p) { (void)i;(void)p; return E_NOTIMPL; }
static const IActiveScriptVtbl kMockScriptEngVtbl = {
    mse_qi, mse_ar, mse_rl, mse_setsite, mse_getsite, mse_setstate, mse_getstate,
    mse_close, mse_additem, mse_addtl, mse_getdisp, mse_getcurtid, mse_gettid, mse_gettidstate, mse_intr, mse_clone
};

typedef struct MockEngCF { const IClassFactoryVtbl *lpVtbl; volatile LONG refs; MockScriptEng *eng; } MockEngCF;
static HRESULT WINAPI mcf_qi(IClassFactory *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { InterlockedIncrement(&((MockEngCF *)i)->refs); *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mcf_ar(IClassFactory *i) { return (ULONG)InterlockedIncrement(&((MockEngCF *)i)->refs); }
static ULONG WINAPI mcf_rl(IClassFactory *i) { return (ULONG)InterlockedDecrement(&((MockEngCF *)i)->refs); }
static HRESULT WINAPI mcf_ci(IClassFactory *i, IUnknown *o, REFIID r, void **p)
{
    if (o) return CLASS_E_NOAGGREGATION;
    MockScriptEng *e = ((MockEngCF *)i)->eng;
    return e->lpVtbl->QueryInterface((IActiveScript *)e, r, p);
}
static HRESULT WINAPI mcf_ls(IClassFactory *i, BOOL f) { (void)i;(void)f; return S_OK; }
static const IClassFactoryVtbl kMockEngCFVtbl = { mcf_qi, mcf_ar, mcf_rl, mcf_ci, mcf_ls };

static void test_h16l_22(void)
{
#ifdef _WIN64
    return; /* msscript.ocx (CLSID_ScriptControl) is 32-bit-only on Win11; fully tested on i386 */
#else
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    void *outpg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(noacc && outpg, "H16L-22 VirtualAlloc");
    if (!noacc || !outpg) return;
    DWORD oldp = 0;

    /* Register mock language "H16MockLang" -> kCLSID_MockH16Eng in HKCU\Software\Classes */
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\H16MockLang\\CLSID", 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS,
          "H16L-22 reg key");
    if (hk) {
        const WCHAR *clsid_s = L"{16161616-1440-4000-8000-000000001622}";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)clsid_s, (DWORD)((wcslen(clsid_s) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    MockTypeInfo ti;
    memset(&ti, 0, sizeof(ti));
    ti.lpVtbl = &kMockTypeInfoVtbl;
    ti.refs = 1;
    ti.noaccess_page = noacc;
    ti.protect_out_page = outpg;
    ti.good_ta.cFuncs = 1;
    ti.good_fd.memid = 1;
    ti.good_fd.cParams = 1;
    ti.good_fd.elemdescFunc.tdesc.vt = VT_I4;

    MockCodeDisp disp = { &kMockCodeDispVtbl, 1, &ti };
    MockScriptEng eng;
    memset(&eng, 0, sizeof(eng));
    eng.lpVtbl = &kMockScriptEngVtbl;
    eng.refs = 1;
    eng.state = SCRIPTSTATE_INITIALIZED;
    eng.disp = &disp;
    eng.parse.lpVtbl = &kMockScriptParseVtbl;
    eng.parse.eng = &eng;
    eng.protect_out_page = outpg;

    MockEngCF cf = { &kMockEngCFVtbl, 1, &eng };
    DWORD reg_ck = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_MockH16Eng, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_ck);
    CHECK(SUCCEEDED(hr), "H16L-22 CoRegisterClassObject hr=0x%lx", (unsigned long)hr);

    IScriptControlC *sc = NULL;
    hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IScriptControl, (void **)&sc);
    CHECK(SUCCEEDED(hr) && sc, "H16L-22 create ScriptControl");
    if (sc) {
        BSTR lang = SysAllocString(L"H16MockLang");
        hr = sc->lpVtbl->put_Language(sc, lang);
        SysFreeString(lang);
        CHECK(SUCCEEDED(hr), "H16L-22 put_Language(H16MockLang) hr=0x%lx", (unsigned long)hr);

        /* 7a. ScriptControl::get_State post-AppCall poke */
        eng.protect_in_getstate = 1;
        hr = sc->lpVtbl->get_State(sc, (LONG *)outpg);
        VirtualProtect(outpg, 4096, PAGE_READWRITE, &oldp);
        CHECK(hr == E_POINTER, "H16L-22 ScriptControl::get_State poke hr=0x%lx", (unsigned long)hr);

        /* 7b. ScriptModuleCollection::Add guest-heap name + post-AppCall poke */
        IScriptModuleCollC *mods = NULL;
        if (SUCCEEDED(sc->lpVtbl->get_Modules(sc, &mods)) && mods) {
            BSTR mnm = SysAllocString(L"Mod1");
            eng.protect_in_additem = 1;
            hr = mods->lpVtbl->Add(mods, mnm, NULL, (IDispatch **)outpg);
            VirtualProtect(outpg, 4096, PAGE_READWRITE, &oldp);
            SysFreeString(mnm);
            CHECK(hr == E_POINTER, "H16L-22 Modules::Add post-AppCall poke hr=0x%lx", (unsigned long)hr);
            CHECK(eng.bad_item_ptrs == 0, "H16L-23 Modules::Add guest-heap AddNamedItem name (bad=%d)", eng.bad_item_ptrs);
            mods->lpVtbl->Release(mods);
        }

        /* 7c. ScriptProcedureCollection::get_Count & get__NewEnum & get_Item & Next */
        IScriptProcedureCollC *procs = NULL;
        if (SUCCEEDED(sc->lpVtbl->get_Procedures(sc, &procs)) && procs) {
            /* Unprobed PAGE_NOACCESS TYPEATTR in get_Count and get__NewEnum */
            ti.bad_typeattr = 1;
            LONG cnt = -1;
            hr = procs->lpVtbl->get_Count(procs, &cnt);
            CHECK(hr == E_POINTER, "H16L-22 get_Count PAGE_NOACCESS TYPEATTR hr=0x%lx", (unsigned long)hr);
            IUnknown *enu = NULL;
            hr = procs->lpVtbl->get__NewEnum(procs, &enu);
            CHECK(hr == E_POINTER && !enu, "H16L-22 get__NewEnum PAGE_NOACCESS TYPEATTR hr=0x%lx", (unsigned long)hr);
            ti.bad_typeattr = 0;

            /* Post-AppCall poke in get_Count */
            ti.protect_in_gettypeattr = 1;
            hr = procs->lpVtbl->get_Count(procs, (LONG *)outpg);
            VirtualProtect(outpg, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER, "H16L-22 get_Count post-AppCall poke hr=0x%lx", (unsigned long)hr);

            /* Unprobed PAGE_NOACCESS FUNCDESC in get_Item and ScriptProcEnum::Next */
            ti.bad_funcdesc = 1;
            VARIANT idxv; VariantInit(&idxv); idxv.vt = VT_I4; idxv.lVal = 1;
            IDispatch *po = NULL;
            hr = procs->lpVtbl->get_Item(procs, idxv, &po);
            CHECK(hr == E_POINTER && !po, "H16L-22 get_Item PAGE_NOACCESS FUNCDESC hr=0x%lx", (unsigned long)hr);

            hr = procs->lpVtbl->get__NewEnum(procs, &enu);
            CHECK(SUCCEEDED(hr) && enu, "H16L-22 get__NewEnum valid TYPEATTR");
            if (enu) {
                IEnumVARIANT *ev = NULL;
                if (SUCCEEDED(enu->lpVtbl->QueryInterface(enu, &IID_IEnumVARIANT, (void **)&ev)) && ev) {
                    VARIANT rg[1]; VariantInit(&rg[0]);
                    ULONG got = 99;
                    hr = ev->lpVtbl->Next(ev, 1, rg, &got);
                    CHECK(hr == E_POINTER, "H16L-22 ScriptProcEnum::Next PAGE_NOACCESS FUNCDESC hr=0x%lx", (unsigned long)hr);
                    ev->lpVtbl->Reset(ev);
                    /* Valid FUNCDESC + post-AppCall PAGE_NOACCESS on rgVar */
                    ti.bad_funcdesc = 0;
                    ti.protect_in_getnames = 1;
                    hr = ev->lpVtbl->Next(ev, 1, (VARIANT *)outpg, &got);
                    VirtualProtect(outpg, 4096, PAGE_READWRITE, &oldp);
                    CHECK(hr == E_POINTER, "H16L-22 ScriptProcEnum::Next post-AppCall poke hr=0x%lx", (unsigned long)hr);
                    ev->lpVtbl->Release(ev);
                }
                enu->lpVtbl->Release(enu);
            }

            /* Valid FUNCDESC + post-AppCall PAGE_NOACCESS in get_Item */
            ti.bad_funcdesc = 0;
            ti.protect_in_getnames = 1;
            hr = procs->lpVtbl->get_Item(procs, idxv, (IDispatch **)outpg);
            VirtualProtect(outpg, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER, "H16L-22 get_Item post-AppCall poke hr=0x%lx", (unsigned long)hr);

            /* ScriptProcedureCollectionObj::Invoke (DISPID 0 Item & DISPID 1 Count) post-AppCall poke (R1 #3) */
            DISPPARAMS dp_item = { &idxv, NULL, 1, 0 };
            ti.protect_in_getnames = 1;
            hr = procs->lpVtbl->Invoke(procs, 0, &kIID_NULL, 0, DISPATCH_PROPERTYGET | DISPATCH_METHOD, &dp_item, (VARIANT *)outpg, NULL, NULL);
            VirtualProtect(outpg, 4096, PAGE_READWRITE, &oldp);
            CHECK(hr == E_POINTER, "H16L-22 Procedures::Invoke(Item) post-AppCall poke hr=0x%lx", (unsigned long)hr);

            procs->lpVtbl->Release(procs);
            procs = NULL;
            if (SUCCEEDED(sc->lpVtbl->get_Procedures(sc, &procs)) && procs) {
                DISPPARAMS dp_empty = { NULL, NULL, 0, 0 };
                ti.protect_in_gettypeattr = 1;
                hr = procs->lpVtbl->Invoke(procs, 1, &kIID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, (VARIANT *)outpg, NULL, NULL);
                VirtualProtect(outpg, 4096, PAGE_READWRITE, &oldp);
                CHECK(hr == E_POINTER, "H16L-22 Procedures::Invoke(Count) post-AppCall poke hr=0x%lx", (unsigned long)hr);
                procs->lpVtbl->Release(procs);
            }
        }
        sc->lpVtbl->Release(sc);
    }

    if (reg_ck) CoRevokeClassObject(reg_ck);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\H16MockLang\\CLSID");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\H16MockLang");
    VirtualFree(outpg, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);
#endif
}

/* ============================================================================
 * 8. H16L-19: ProtocolObj HTTP worker blocked in POST stream wait -> ExitProcess
 * ============================================================================ */
typedef struct H19Sink {
    const IInternetProtocolSinkVtbl *lpVtbl;
    volatile LONG refs;
    HANDLE ev_switched;
} H19Sink;
static HRESULT WINAPI h19s_qi(IInternetProtocolSink *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IInternetProtocolSink)) {
        InterlockedIncrement(&((H19Sink *)i)->refs); *p = i; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI h19s_ar(IInternetProtocolSink *i) { return (ULONG)InterlockedIncrement(&((H19Sink *)i)->refs); }
static ULONG WINAPI h19s_rl(IInternetProtocolSink *i) { return (ULONG)InterlockedDecrement(&((H19Sink *)i)->refs); }
static HRESULT WINAPI h19s_switch(IInternetProtocolSink *i, PROTOCOLDATA *pd)
{
    H19Sink *s = (H19Sink *)i;
    if (pd && pd->dwState == 1 /* HSTATE_SEND_STREAM */) SetEvent(s->ev_switched);
    return S_OK;
}
static HRESULT WINAPI h19s_prog(IInternetProtocolSink *i, ULONG st, LPCWSTR txt) { (void)i;(void)st;(void)txt; return S_OK; }
static HRESULT WINAPI h19s_data(IInternetProtocolSink *i, DWORD f, ULONG p, ULONG m) { (void)i;(void)f;(void)p;(void)m; return S_OK; }
static HRESULT WINAPI h19s_res(IInternetProtocolSink *i, HRESULT h, DWORD e, LPCWSTR t) { (void)i;(void)h;(void)e;(void)t; return S_OK; }
static const IInternetProtocolSinkVtbl kH19SinkVtbl = { h19s_qi, h19s_ar, h19s_rl, h19s_switch, h19s_prog, h19s_data, h19s_res };

typedef struct H19BindInfo {
    const IInternetBindInfoVtbl *lpVtbl;
    volatile LONG refs;
    IStream *post_stm;
} H19BindInfo;
static HRESULT WINAPI h19b_qi(IInternetBindInfo *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetBindInfo)) {
        InterlockedIncrement(&((H19BindInfo *)i)->refs); *p = i; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI h19b_ar(IInternetBindInfo *i) { return (ULONG)InterlockedIncrement(&((H19BindInfo *)i)->refs); }
static ULONG WINAPI h19b_rl(IInternetBindInfo *i) { return (ULONG)InterlockedDecrement(&((H19BindInfo *)i)->refs); }
static HRESULT WINAPI h19b_getbi(IInternetBindInfo *i, DWORD *pbindf, BINDINFO *pbi)
{
    H19BindInfo *b = (H19BindInfo *)i;
    *pbindf = BINDF_ASYNCHRONOUS | BINDF_FROMURLMON;
    pbi->dwBindVerb = BINDVERB_POST;
    pbi->stgmedData.tymed = TYMED_ISTREAM;
    pbi->stgmedData.pstm = b->post_stm;
    b->post_stm->lpVtbl->AddRef(b->post_stm);
    return S_OK;
}
static HRESULT WINAPI h19b_getbs(IInternetBindInfo *i, ULONG t, LPOLESTR *r, ULONG c, ULONG *f) { (void)i;(void)t;(void)r;(void)c; if (f) *f = 0; return INET_E_DEFAULT_ACTION; }
static const IInternetBindInfoVtbl kH19BindInfoVtbl = { h19b_qi, h19b_ar, h19b_rl, h19b_getbi, h19b_getbs };

static int run_h19_exit_child(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IInternetProtocol *prot = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &kIID_IInternetProtocol, (void **)&prot);
    if (FAILED(hr) || !prot) return 2;
    AuditStream stm = { &kAuditStreamVtbl, 1, 0, 0 };
    H19Sink sink = { &kH19SinkVtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL) };
    H19BindInfo bi = { &kH19BindInfoVtbl, 1, (IStream *)&stm };
    hr = prot->lpVtbl->Start(prot, L"http://127.0.0.1:9/h19", (IInternetProtocolSink *)&sink, (IInternetBindInfo *)&bi, 0, 0);
    if (FAILED(hr)) return 3;
    if (WaitForSingleObject(sink.ev_switched, 2000) != WAIT_OBJECT_0) return 4;
    /* Give worker a tiny moment to enter the post-stream cond_wait, then ExitProcess while blocked! */
    Sleep(20);
    ExitProcess(0);
}

static void test_h16l_19(const char *exe)
{
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" --h19-exit", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "H16L-19 CreateProcess child");
    if (pi.hProcess) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 2500);
        DWORD ec = 999;
        if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
        else TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0,
              "H16L-19 ProtocolObj HTTP worker must exit promptly on ExitProcess (wr=%lu ec=%lu)",
              (unsigned long)wr, (unsigned long)ec);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--h19-exit") == 0)
        return run_h19_exit_child();

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_h16l_16();
    test_h16l_17_and_23_sax();
    test_h16l_23_sax_attrs();
    test_h16l_23_streams_and_proto();
    test_h16l_20();
    test_h16l_21();
    test_h16l_22();
    test_h16l_19(argv[0]);

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H16L_WEB_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H16L_WEB_1440 OK\n");
    return 0;
}
