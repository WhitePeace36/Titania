# GLU for glu32.dll (src/glu.cpp)

SGI's OpenGL Utility Library reference implementation, the code Windows' glu32 (GLU 1.2) also comes from.

| Directory | Origin | What |
|---|---|---|
| `wine/` | Wine 11.23 (6a4bd25), `dlls/glu32` | tessellator (Eric Veach's), quadrics, mipmap builders and `gluScaleImage`, projection. SGI's code as Wine trimmed it to Windows' GLU 1.2 (no packed pixel types, 1D/2D only, `GL_OUT_OF_MEMORY` without a context) |
| `libnurbs/`, `include/` | Mesa GLU (gitlab.freedesktop.org/mesa/glu, 2318f59) | the NURBS renderer (Wine has none) and the GL/glu.h it reads (`compat/gluos.h` replaces Mesa's OS glue) |
| `compat/` | Titania | build glue: Windows calling convention on the API and callbacks, `HeapAlloc` -> `malloc`, GL calls through opengl32's host slots (`glu_gl.h`); `compat/wine/glu.h` is mingw-w64's public-domain glu.h |

Files are unmodified; local changes go into `compat/` only. Update by copying the same files from newer Wine/Mesa.
`SHA256SUMS` lists every vendored file (`sha256sum -c SHA256SUMS` here); compare against the upstream trees above
(Wine `dlls/glu32/*`, Mesa GLU `src/libnurbs/*` and `include/GL/glu.h`, mingw-w64 `mingw-w64-headers/include/GL/glu.h`)
and regenerate it with the update.

libnurbs keeps SGI's `exit()`/`abort()` on internal "can't happen" states (partitionY.cc, mapdesc.cc, renderhints.cc);
none is reachable from the API's validated paths.

## License

SGI Free Software License B, Version 2.0 (Sept. 18, 2008), `LICENSE` (installed as glu-LICENSE by the package): SGI relicensed all of
its FreeB 1.0/1.1 code (the `libnurbs` headers still name 1.1) under 2.0 in 2008. FreeB 2.0 is X11-style and
GPL-compatible (FSF), so it fits Titania's GPL-2.0; Wine's edits in `wine/` are under Wine's LGPL-2.1+, also
GPL-compatible. Keep the notices in the files.
