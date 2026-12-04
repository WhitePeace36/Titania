/* Titania: the GL functions GLU calls (as name[0](...), which also works after "::"). Each is a slot in opengl32 (src/opengl.cpp tt_gl_host_slot) that holds the
 * host driver's function once WGL has started, so GLU calls the driver directly, without opengl32's ms_abi thunks.
 * src/glu.cpp binds the slots; the GLU sources (glu_build.h) call through them. Needs GL/gl.h. */
#ifndef TT_GLU_GL_H
#define TT_GLU_GL_H
#define GLU_GL_FUNCS(X) \
    X(glBegin) \
    X(glColor3f) \
    X(glDisable) \
    X(glEnable) \
    X(glEnd) \
    X(glEvalCoord1f) \
    X(glEvalCoord2f) \
    X(glEvalMesh1) \
    X(glEvalMesh2) \
    X(glEvalPoint1) \
    X(glEvalPoint2) \
    X(glGetFloatv) \
    X(glGetIntegerv) \
    X(glGetString) \
    X(glGetTexLevelParameteriv) \
    X(glIsEnabled) \
    X(glMap1f) \
    X(glMap2f) \
    X(glMapGrid1f) \
    X(glMapGrid2d) \
    X(glMapGrid2f) \
    X(glMultMatrixd) \
    X(glMultMatrixf) \
    X(glNormal3f) \
    X(glNormal3fv) \
    X(glOrtho) \
    X(glPixelStorei) \
    X(glPolygonMode) \
    X(glPopAttrib) \
    X(glPushAttrib) \
    X(glScalef) \
    X(glTexCoord2f) \
    X(glTexImage1D) \
    X(glTexImage2D) \
    X(glTranslated) \
    X(glTranslatef) \
    X(glVertex2f) \
    X(glVertex2fv) \
    X(glVertex3f) \
    X(glVertex3fv)
#ifdef __cplusplus
extern "C" {
#endif
#define GLU_GL_SLOT(f) extern __typeof__(f) **glu_slot_##f;
GLU_GL_FUNCS(GLU_GL_SLOT)
#undef GLU_GL_SLOT
#ifdef __cplusplus
}
#endif
#ifndef GLU_GL_NO_REDIRECT
#define glBegin glu_slot_glBegin[0]
#define glColor3f glu_slot_glColor3f[0]
#define glDisable glu_slot_glDisable[0]
#define glEnable glu_slot_glEnable[0]
#define glEnd glu_slot_glEnd[0]
#define glEvalCoord1f glu_slot_glEvalCoord1f[0]
#define glEvalCoord2f glu_slot_glEvalCoord2f[0]
#define glEvalMesh1 glu_slot_glEvalMesh1[0]
#define glEvalMesh2 glu_slot_glEvalMesh2[0]
#define glEvalPoint1 glu_slot_glEvalPoint1[0]
#define glEvalPoint2 glu_slot_glEvalPoint2[0]
#define glGetFloatv glu_slot_glGetFloatv[0]
#define glGetIntegerv glu_slot_glGetIntegerv[0]
#define glGetString glu_slot_glGetString[0]
#define glGetTexLevelParameteriv glu_slot_glGetTexLevelParameteriv[0]
#define glIsEnabled glu_slot_glIsEnabled[0]
#define glMap1f glu_slot_glMap1f[0]
#define glMap2f glu_slot_glMap2f[0]
#define glMapGrid1f glu_slot_glMapGrid1f[0]
#define glMapGrid2d glu_slot_glMapGrid2d[0]
#define glMapGrid2f glu_slot_glMapGrid2f[0]
#define glMultMatrixd glu_slot_glMultMatrixd[0]
#define glMultMatrixf glu_slot_glMultMatrixf[0]
#define glNormal3f glu_slot_glNormal3f[0]
#define glNormal3fv glu_slot_glNormal3fv[0]
#define glOrtho glu_slot_glOrtho[0]
#define glPixelStorei glu_slot_glPixelStorei[0]
#define glPolygonMode glu_slot_glPolygonMode[0]
#define glPopAttrib glu_slot_glPopAttrib[0]
#define glPushAttrib glu_slot_glPushAttrib[0]
#define glScalef glu_slot_glScalef[0]
#define glTexCoord2f glu_slot_glTexCoord2f[0]
#define glTexImage1D glu_slot_glTexImage1D[0]
#define glTexImage2D glu_slot_glTexImage2D[0]
#define glTranslated glu_slot_glTranslated[0]
#define glTranslatef glu_slot_glTranslatef[0]
#define glVertex2f glu_slot_glVertex2f[0]
#define glVertex2fv glu_slot_glVertex2fv[0]
#define glVertex3f glu_slot_glVertex3f[0]
#define glVertex3fv glu_slot_glVertex3fv[0]
#endif
#endif
