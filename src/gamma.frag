#version 450
/* a pixel of the picture through the program's gamma ramp, in place (src/vk_gamma.cpp) */
layout(constant_id = 0) const bool srgb = false;   /* the format decodes and encodes: the ramp is for the stored value */
layout(input_attachment_index = 0, set = 0, binding = 0) uniform subpassInput picture;
layout(set = 0, binding = 1, std140) uniform table { vec4 ramp[256]; };
layout(location = 0) out vec4 colour;
void main()
{
    vec4 c = subpassLoad(picture);
    vec3 v = clamp(c.rgb, 0.0, 1.0);
    if (srgb) v = mix(1.055 * pow(v, vec3(1.0 / 2.4)) - 0.055, v * 12.92, lessThanEqual(v, vec3(0.0031308)));
    for (int k = 0; k < 3; k++) {
        float at = v[k] * 255.0;
        int i = int(at);
        v[k] = mix(ramp[i][k], ramp[min(i + 1, 255)][k], at - float(i));
    }
    if (srgb) v = mix(pow((v + 0.055) / 1.055, vec3(2.4)), v / 12.92, lessThanEqual(v, vec3(0.04045)));
    colour = vec4(v, c.a);
}
