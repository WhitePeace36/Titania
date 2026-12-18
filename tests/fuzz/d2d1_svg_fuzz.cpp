/* Direct2D SVG XML & attribute parser (src/d2d1_svg.cpp): exercises libxml2-backed
 * parse_xml, serialize_elem round-trip, and direct CSS/SVG value parsers (parse_color,
 * parse_transform, parse_par, pod_parse, parse_paint, parse_dashes, parse_points,
 * parse_path, fmt_path, fmt_dashes). */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "d2d1_svg.cpp"
#include <stdlib.h>

namespace d2d {
/* Minimal stubs for d2d1.cpp helpers referenced by d2d1_svg.cpp */
void factory_addref(Factory *) {}
void factory_release(Factory *) {}
void factory_lock(Factory *) {}
void factory_unlock(Factory *) {}
Mat mul(const Mat &a, const Mat &b)
{
    return { a._11 * b._11 + a._12 * b._21, a._11 * b._12 + a._12 * b._22,
             a._21 * b._11 + a._22 * b._21, a._21 * b._12 + a._22 * b._22,
             a._31 * b._11 + a._32 * b._21 + b._31, a._31 * b._12 + a._32 * b._22 + b._32 };
}
HRESULT create_path_geometry(Factory *, ID2D1PathGeometry1 **) { return E_NOTIMPL; }
HRESULT create_rect_geometry(Factory *, const D2D1_RECT_F &, ID2D1RectangleGeometry **) { return E_NOTIMPL; }
HRESULT create_rounded_rect_geometry(Factory *, const D2D1_ROUNDED_RECT &, ID2D1RoundedRectangleGeometry **) { return E_NOTIMPL; }
HRESULT create_ellipse_geometry(Factory *, const D2D1_ELLIPSE &, ID2D1EllipseGeometry **) { return E_NOTIMPL; }
HRESULT create_stroke_style(Factory *, const D2D1_STROKE_STYLE_PROPERTIES1 &, const FLOAT *, UINT32, ID2D1StrokeStyle1 **) { return E_NOTIMPL; }
} // namespace d2d

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;
    std::string s((const char *)in.p, in.n);

    using namespace d2d;
    if ((mode & 3) == 0) {
        /* Full SVG XML DOM parse + attribute parsing + serialization round-trip */
        auto *life = new (std::nothrow) DocLife{ 1, nullptr, nullptr };
        if (life) {
            Elem *root = nullptr;
            if (SUCCEEDED(parse_xml(life, s, &root)) && root) {
                std::string out;
                serialize(root, out, true);
                /* Walk tree and query attributes */
                UINT32 ac = root->GetSpecifiedAttributeCount();
                for (UINT32 i = 0; i < ac && i < 32; i++) {
                    WCHAR name[64];
                    BOOL inh = FALSE;
                    if (SUCCEEDED(root->GetSpecifiedAttributeName(i, name, 64, &inh))) {
                        WCHAR val[128];
                        root->GetAttributeStr(name, STR_SVG, val, 128);
                    }
                }
                root->Release();
            }
            life_unref(life);
        }
    } else {
        /* Direct SVG attribute micro-parsers */
        Scan sc(s);
        D2D1_COLOR_F col{};
        parse_color(sc, col);

        Scan sc2(s);
        Mat xf{};
        parse_transform(sc2, xf);

        Scan sc3(s);
        D2D1_SVG_PRESERVE_ASPECT_RATIO par{};
        parse_par(sc3, par);

        PaintVal pv{};
        parse_paint(s, pv);

        std::vector<D2D1_SVG_LENGTH> dashes;
        parse_dashes(s, dashes);
        std::string fd = fmt_dashes(dashes);

        std::vector<D2D1_POINT_2F> pts;
        parse_points(s, pts);

        PathVal path;
        parse_path(s, path);
        std::string fp = fmt_path(path);

        Pod pod{};
        pod_parse((Kind)((mode >> 2) % 16), s, 0, pod);
    }
    return 0;
}
