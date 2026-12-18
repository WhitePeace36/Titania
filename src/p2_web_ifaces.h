#pragma once
/*
 * Cross-TU hooks for the 58 P2-2 web / URL moniker / MSXML COM interfaces
 * implemented in src/p2_web_ifaces.cpp.
 */
#include "titania.h"
#include "com.h"
#include "oleauto.h"
#include <libxml/tree.h>
#include <string>
#include <vector>

/* ---- URL Moniker tear-offs / helpers (wired into urlmon.cpp & p2_web_mshtml_classes.cpp) ---- */

/* QueryInterface hook for IUri / CUri objects: handles IUriBuilderFactory. */
HRESULT tt_p2_web_uri_qi(tt::IUnknown *owner, void *iuri_or_null, const GUID &iid, void **out);

/* QueryInterface hook for SecurityManager / HTMLDocument: handles IInternetHostSecurityManager,
 * IWindowForBindingUI, IHttpSecurity. */
HRESULT tt_p2_web_secmgr_qi(tt::IUnknown *owner, const WCHAR *origin_url, const GUID &iid, void **out);

/* QueryInterface hook for UrlMoniker / ProtocolObj: handles IBindHost, IMonikerProp, IBindProtocol,
 * ISoftDistExt, IWinInetInfo, IWinInetHttpInfo, IWinInetHttpTimeouts, IGetBindHandle. */
HRESULT tt_p2_web_moniker_proto_qi(tt::IUnknown *owner, const WCHAR *url, DWORD status_code,
                                   const WCHAR *content_type, const WCHAR *raw_headers,
                                   const GUID &iid, void **out);

/* QueryInterface hook for SimpleBinding: handles IWinInetInfo, IWinInetHttpInfo,
 * IWinInetHttpTimeouts, IGetBindHandle, IBindHost. */
HRESULT tt_p2_web_binding_qi(tt::IUnknown *owner, const WCHAR *url, DWORD status_code,
                             const WCHAR *content_type, const WCHAR *raw_headers,
                             const GUID &iid, void **out);

/* QueryInterface hook for ProxyUrlBsc / DwnBindInfoObj: handles IBindStatusCallbackEx,
 * IAuthenticate, IAuthenticateEx, IHttpNegotiate, IHttpNegotiate2, IWindowForBindingUI,
 * IHttpSecurity, IBindCallbackRedirect, IWinInetHttpTimeouts. */
HRESULT tt_p2_web_bsc_qi(tt::IUnknown *owner, DWORD bindf, const WCHAR *url,
                         const GUID &iid, void **out);

/* ---- MSXML SAX2 / VBSAX2 / NamespacePrefixes / XHR2-3 hooks (wired into p2_web_script_classes.cpp) ---- */

/* Build an IMXNamespacePrefixes collection from a list of UTF-16 prefix strings. */
HRESULT tt_p2_web_create_ns_prefixes(const std::vector<std::u16string> &prefixes, IDispatch **out);

/* Create an IVBSAXAttributes tear-off wrapping a SAXAttributes owner that exposes ISAXAttributes. */
HRESULT tt_p2_web_create_vbsax_attributes(tt::IUnknown *owner, const GUID &iid, void **out);

/* Create a SAX locator implementing ISAXLocator + IVBSAXLocator (and optional owner delegation). */
HRESULT tt_p2_web_create_sax_locator(int32_t line, int32_t col, const WCHAR *pub_id,
                                     const WCHAR *sys_id, const GUID &iid, void **out);

/* QueryInterface hook for SAXXMLReaderObj: handles ISAXXMLReader, IVBSAXXMLReader,
 * ISAXXMLFilter, IVBSAXXMLFilter, IMXXMLFilter, ISAXLocator, IVBSAXLocator,
 * ISAXEntityResolver, IVBSAXEntityResolver. */
HRESULT tt_p2_web_sax_reader_qi(tt::IUnknown *owner, const GUID &iid, void **out);

/* Dispatch a parsed libxml2 document to optional VBSAX / Lexical / Decl / DTD / EntityResolver
 * handlers stored on a reader (invoked outside any mutex). */
HRESULT tt_p2_web_sax_dispatch_vb(tt::IUnknown *vb_content_handler,
                                  tt::IUnknown *sax_lexical_handler,
                                  tt::IUnknown *vb_lexical_handler,
                                  tt::IUnknown *sax_decl_handler,
                                  tt::IUnknown *vb_decl_handler,
                                  tt::IUnknown *sax_dtd_handler,
                                  tt::IUnknown *vb_dtd_handler,
                                  xmlDocPtr doc, const WCHAR *sys_id,
                                  bool use_ns, bool ns_prefixes,
                                  volatile LONG *aborted_flag);

/* Invoke a guest IVBSAXErrorHandler::fatalError / error safely outside locks. */
void tt_p2_web_sax_report_vb_error(tt::IUnknown *vb_err_handler, int32_t line, int32_t col,
                                   const WCHAR *sys_id, const WCHAR *msg, HRESULT code);

/* QueryInterface hook for MXWriterObj: handles IVBSAXContentHandler, ISAXLexicalHandler,
 * IVBSAXLexicalHandler, ISAXDeclHandler, IVBSAXDeclHandler, ISAXDTDHandler, IVBSAXDTDHandler,
 * ISAXErrorHandler, IVBSAXErrorHandler, IMXXMLFilter, IMXSchemaDeclHandler,
 * ISAXEntityResolver, IVBSAXEntityResolver. */
HRESULT tt_p2_web_mx_writer_qi(tt::IUnknown *owner, const GUID &iid, void **out);

/* QueryInterface hook for FreeThreadedXMLHTTP60Obj: exposes default IXMLHTTPRequest2Callback /
 * IXMLHTTPRequest3Callback if queried directly, and helper to safely notify a guest callback. */
HRESULT tt_p2_web_xhr_callback_qi(tt::IUnknown *owner, const GUID &iid, void **out);
HRESULT tt_p2_web_xhr_notify_callback(tt::IUnknown *guest_cb, tt::IUnknown *xhr,
                                      DWORD status, const WCHAR *status_text,
                                      tt::IUnknown *resp_stream, HRESULT err_hr);

/* ---- MSXML SOM (ISchema*), ParseError2, DSOControl, XTLRuntime (wired into msxml.cpp) ---- */

/* Build an ISchema SOM object from a parsed XSD libxml2 document. */
HRESULT tt_p2_web_build_schema_som(xmlDocPtr xsd_doc, const char *target_ns,
                                   const GUID &iid, void **out);

/* Look up an element or attribute declaration in an XSD libxml2 document as an ISchemaItem. */
HRESULT tt_p2_web_find_schema_decl(xmlDocPtr xsd_doc, const char *target_ns,
                                   const char *local_name, bool is_attr,
                                   const GUID &iid, void **out);

/* Create an IXMLDOMParseErrorCollection containing a single IXMLDOMParseError2 (or empty if code == 0). */
HRESULT tt_p2_web_create_parse_error_collection(tt::IUnknown *err_item_or_null,
                                                const GUID &iid, void **out);

/* Create an IDSOControl tear-off backed by an IXMLDOMDocument owner. */
HRESULT tt_p2_web_create_dso_control_for_doc(tt::IUnknown *doc_owner, const GUID &iid, void **out);

/* Normalize a local DOS/UNC path or file: URL to Windows path(s); returns false for non-file: URI schemes. */
bool tt_file_url_to_win_path(const std::u16string &url, std::u16string *decoded_out,
                             std::u16string *raw_out = nullptr, bool *is_file_url_out = nullptr);
bool tt_file_url_to_win_path_u8(const std::string &url, std::string *decoded_out,
                                std::string *raw_out = nullptr, bool *is_file_url_out = nullptr);
HANDLE tt_open_local_url_file(const std::u16string &url, bool require_file_scheme = false,
                              std::u16string *opened_path = nullptr);
