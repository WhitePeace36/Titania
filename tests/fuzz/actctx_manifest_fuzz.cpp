/* Win32 Side-by-Side (SxS) XML Application/Assembly Manifest parser (src/actctx.cpp):
 * exercises parse_manifest, manifest_setting, manifest_deps, manifest_com (comClass,
 * clrClass, clrSurrogate, comInterfaceProxyStub, comInterfaceExternalProxyStub,
 * windowClass, typelib, file, assemblyIdentity), build_sxs_sections, parse_version,
 * guid_of, and olemisc_of on exact-sized XML manifest buffers. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "actctx.cpp"

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 32768) in.n = 32768;

    std::vector<char> buf(in.n);
    if (in.n) memcpy(buf.data(), in.p, in.n);

    /* 1. parse_manifest (trims leading/trailing whitespace/NUL padding + parses XML) */
    {
        std::vector<char> copy = buf;
        size_t len = copy.size();
        xmlDocPtr doc = parse_manifest(copy.empty() ? nullptr : copy.data(), &len);
        if (doc) xmlFreeDoc(doc);
    }

    /* 2. manifest_setting across Windows manifest namespaces */
    if (!buf.empty()) {
        static const char *const kNs[] = {
            "http://schemas.microsoft.com/SMI/2005/WindowsSettings",
            "http://schemas.microsoft.com/SMI/2016/WindowsSettings",
            "http://schemas.microsoft.com/SMI/2019/WindowsSettings",
        };
        static const char *const kNames[] = { "dpiAware", "dpiAwareness", "activeCodePage", "longPathAware" };
        char *val = manifest_setting(buf.data(), buf.size(), kNs[mode % 3], kNames[(mode >> 2) & 3]);
        free(val);
    }

    /* 3. manifest_deps (dependency/dependentAssembly/assemblyIdentity + path_safe checks) */
    if (!buf.empty()) {
        auto deps = manifest_deps(buf.data(), buf.size());
        for (const auto &dep : deps) {
            uint64_t ver = 0;
            parse_version(dep.version.c_str(), &ver);
        }
    }

    /* 4. manifest_com + build_sxs_sections (COM, CLR, ProxyStub, WindowClass, TypeLib binary SxS sections) */
    if (!buf.empty()) {
        sxs_set set;
        manifest_com(set, buf.data(), buf.size(), "", (mode & 16) != 0, 1,
                     "C:\\app\\app.manifest", "C:\\app\\");
        build_sxs_sections(set);
    }

    /* 5. Direct attribute micro-parsers */
    if (!buf.empty() && buf.size() <= 512) {
        std::string s(buf.data(), buf.size());
        GUID g{};
        guid_of(s, &g);
        uint64_t v = 0;
        parse_version(s.c_str(), &v);
        olemisc_of(s);
    }
    return 0;
}
