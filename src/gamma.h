#pragma once
/* The gamma ramp of SetDeviceGammaRamp (gdi_misc.cpp). It works on this program's own picture, never on the monitor (decision of the
 * owner, 24 December 2026; Windows changes the whole monitor): at the present for Vulkan (vk_gamma.cpp), in the copy that goes to the
 * compositor for GDI and DirectDraw (wayland_surface.cpp), and right before eglSwapBuffers for OpenGL (gl_gamma.cpp). */
#include <stdint.h>
extern int tt_gamma_on;                                /* 0: no ramp, or one that leaves every level: the only thing a hot path looks at */
unsigned tt_gamma_table(uint8_t table[3 * 256]);       /* red, green, blue; returns the number of the ramp */
void tt_gdi_gamma_changed(void);                       /* gdi_region.cpp: all windows go to the compositor again */
