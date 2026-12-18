/* WMI WQL query & object path parsers (src/wmi.cpp + src/wmiutils.cpp): exercises
 * parse_wql (SELECT / ASSOCIATORS OF / WHERE / NOT / AND / OR / LIKE / IS NULL / escapes /
 * numeric comparisons), eval_expr across all CIM types, parse_assoc_object_path, and
 * wmiutils IWbemPath::SetText / GetText / GetKeyList round-trip. */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "wmi.cpp"
#include <stdlib.h>

static tt_com_class *g_com_classes = nullptr;
void tt_com_register(tt_com_class *c) { c->next = g_com_classes; g_com_classes = c; }

static HRESULT create_registered(const GUID &clsid, const GUID &iid, void **out)
{
    for (tt_com_class *c = g_com_classes; c; c = c->next)
        if (c->clsid && *c->clsid == clsid && c->create) return c->create(iid, out);
    return E_NOINTERFACE;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;
    std::string raw((const char *)in.p, in.n);

    /* 1. WQL query parser + AST evaluation against a rich synthetic WMI object */
    {
        query q = parse_wql(raw);
        if (q.ok && q.where) {
            object o;
            o.cls = "Win32_Process";
            o.ns = "ROOT\\CIMV2";
            o.genus = 2;
            o.props.push_back({ "Name", CIM_STRING, "explorer.exe", 0, false, 0.0, {}, 0, false, {}, {} });
            o.props.push_back({ "ProcessId", CIM_UINT32, "", 1234, false, 0.0, {}, 0, false, {}, {} });
            o.props.push_back({ "HandleCount", CIM_SINT32, "", -42, false, 0.0, {}, 0, false, {}, {} });
            o.props.push_back({ "WorkingSetSize", CIM_UINT64, "18446744073709551615", 0, false, 0.0, {}, 0, false, {}, {} });
            o.props.push_back({ "Delta", CIM_SINT64, "-9223372036854775808", 0, false, 0.0, {}, 0, false, {}, {} });
            o.props.push_back({ "Load", CIM_REAL64, "", 0, false, 3.14159, {}, 0, false, {}, {} });
            o.props.push_back({ "Active", CIM_BOOLEAN, "", 1, false, 0.0, {}, 0, false, {}, {} });
            o.props.push_back({ "NullProp", CIM_STRING, "", 0, true, 0.0, {}, 0, false, {}, {} });
            eval_expr(o, q.where.get());
        }
    }

    /* 2. ASSOCIATORS OF object path parser */
    {
        std::string cls;
        std::unique_ptr<expr> w;
        parse_assoc_object_path(raw, cls, w);
    }

    /* 3. wmiutils IWbemPath::SetText / GetText / GetKeyList */
    {
        IWbemPath *path = nullptr;
        if (SUCCEEDED(create_registered(CLSID_WbemDefPath, IID_IWbemPath, (void **)&path)) && path) {
            std::u16string u16;
            u16.reserve(raw.size() + 1);
            for (unsigned char c : raw) u16.push_back(c ? (char16_t)c : u' ');
            static const ULONG modes[] = { 1, 2, 4, 8, 16, 32, 64 };
            ULONG pmode = modes[mode % 7];
            if (SUCCEEDED(path->SetText(pmode, (LPCWSTR)u16.c_str()))) {
                ULONG len = 0;
                path->GetText(0, &len, nullptr);
                if (len > 0 && len < 8192) {
                    std::vector<WCHAR> out(len, 0);
                    path->GetText((mode & 0x80) ? 4 : 0, &len, out.data());
                }
                IWbemPathKeyList *kl = nullptr;
                if (SUCCEEDED(path->GetKeyList(&kl)) && kl) {
                    ULONG cnt = 0;
                    kl->GetCount(&cnt);
                    ULONG klen = 0;
                    kl->GetText(0, &klen, nullptr);
                    if (klen > 0 && klen < 4096) {
                        std::vector<WCHAR> kbuf(klen, 0);
                        kl->GetText(0, &klen, kbuf.data());
                    }
                    kl->Release();
                }
            }
            path->Release();
        }
    }
    return 0;
}
