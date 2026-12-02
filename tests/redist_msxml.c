/* MSXML through COM, for the msxml4 redistributable entry (tests/redist_msxml.sh, and by hand on a prefix with
 * Microsoft's MSXML 4.0 installed):
 *   redist_msxml create [PROGID]   CoCreateInstance(CLSID_DOMDocument40, or PROGID's class): "CREATE <hr> <module>"
 *                                  where module is "native" when msxml4.dll is loaded afterwards, else "builtin"
 *   redist_msxml create2           CoCreateInstance(CLSID_DOMDocument40), then wait (30 s at most) until the class is
 *                                  registered (the background install), then again: "CREATE2 <hr> <module> <hr> <module>"
 *   redist_msxml progid NAME       CLSIDFromProgID(NAME): "PROGID <hr> <clsid>"
 *   redist_msxml xml PROGID        a DOMDocument of PROGID loads a document and an XSLT stylesheet and transforms
 *                                  it: "XML <progid> <module> <result>" or "XML <progid> FAILED <step> <hr>" */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <msxml2.h>
#include <stdio.h>
#include <string.h>

static const GUID clsid_doc40 = { 0x88d969c0, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID iid_unknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID iid_doc = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };

static const char *module(void) { return GetModuleHandleA("msxml4.dll") ? "native" : "builtin"; }

static int xml(const char *progid)
{
    WCHAR w[128]; GUID clsid; HRESULT hr;
    MultiByteToWideChar(CP_ACP, 0, progid, -1, w, 128);
    if ((hr = CLSIDFromProgID(w, &clsid))) { printf("XML %s FAILED progid %08lx\n", progid, (unsigned long)hr); return 1; }
    IXMLDOMDocument *doc = NULL, *xsl = NULL;
    if ((hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &iid_doc, (void **)&doc)) ||
        (hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &iid_doc, (void **)&xsl))) {
        printf("XML %s FAILED create %08lx\n", progid, (unsigned long)hr);
        return 1;
    }
    VARIANT_BOOL ok = VARIANT_FALSE;
    BSTR src = SysAllocString(L"<list><item n=\"2\">b</item><item n=\"1\">a</item></list>");
    BSTR sheet = SysAllocString(L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">"
                                L"<xsl:output method=\"text\"/><xsl:template match=\"/\"><xsl:for-each select=\"list/item\">"
                                L"<xsl:sort select=\"@n\"/><xsl:value-of select=\".\"/>,</xsl:for-each></xsl:template></xsl:stylesheet>");
    if ((hr = IXMLDOMDocument_loadXML(doc, src, &ok)) || ok != VARIANT_TRUE) { printf("XML %s FAILED load %08lx\n", progid, (unsigned long)hr); return 1; }
    if ((hr = IXMLDOMDocument_loadXML(xsl, sheet, &ok)) || ok != VARIANT_TRUE) { printf("XML %s FAILED loadxsl %08lx\n", progid, (unsigned long)hr); return 1; }
    BSTR out = NULL;
    if ((hr = IXMLDOMDocument_transformNode(doc, (IXMLDOMNode *)xsl, &out)) || !out) { printf("XML %s FAILED transform %08lx\n", progid, (unsigned long)hr); return 1; }
    printf("XML %s %s %ls\n", progid, module(), out);
    SysFreeString(out); SysFreeString(src); SysFreeString(sheet);
    IXMLDOMDocument_Release(xsl); IXMLDOMDocument_Release(doc);
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitialize(NULL);
    if (argc >= 2 && !strcmp(argv[1], "create")) {
        IUnknown *u = (IUnknown *)(ULONG_PTR)1;
        GUID cls = clsid_doc40;
        if (argc >= 3) {
            WCHAR w[128];
            MultiByteToWideChar(CP_ACP, 0, argv[2], -1, w, 128);
            HRESULT hp = CLSIDFromProgID(w, &cls);
            if (hp) { printf("CREATE progid %08lx\n", (unsigned long)hp); return 0; }
        }
        HRESULT hr = CoCreateInstance(&cls, NULL, CLSCTX_INPROC_SERVER, &iid_unknown, (void **)&u);
        printf("CREATE %08lx %s\n", (unsigned long)hr, module());
        if (hr == S_OK) IUnknown_Release(u);
        else if (u) printf("CREATE out not cleared\n");
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "create2")) {
        IUnknown *u = NULL;
        HRESULT hr1 = CoCreateInstance(&clsid_doc40, NULL, CLSCTX_INPROC_SERVER, &iid_unknown, (void **)&u);
        const char *m1 = module();
        if (hr1 == S_OK) IUnknown_Release(u);
        HKEY k = NULL;
        for (int i = 0; i < 300 && RegOpenKeyExA(HKEY_CLASSES_ROOT, "CLSID\\{88D969C0-F192-11D4-A65F-0040963251E5}\\InProcServer32", 0, KEY_READ, &k); i++) Sleep(100);
        if (k) RegCloseKey(k);
        Sleep(500);   /* the job's last steps (checks, state) */
        u = NULL;
        HRESULT hr2 = CoCreateInstance(&clsid_doc40, NULL, CLSCTX_INPROC_SERVER, &iid_unknown, (void **)&u);
        printf("CREATE2 %08lx %s %08lx %s%s\n", (unsigned long)hr1, m1, (unsigned long)hr2, module(), k ? "" : " (never registered)");
        if (hr2 == S_OK) IUnknown_Release(u);
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "progid")) {
        WCHAR w[128]; GUID g; WCHAR s[64] = L"";
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, w, 128);
        HRESULT hr = CLSIDFromProgID(w, &g);
        StringFromGUID2(&g, s, 64);
        printf("PROGID %08lx %ls\n", (unsigned long)hr, s);
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "xml")) return xml(argv[2]);
    printf("usage: redist_msxml create | progid NAME | xml PROGID\n");
    return 2;
}
