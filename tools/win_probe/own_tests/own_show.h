/* Put in front of a test by show.py: a failing comparison also prints both of its values (own.c: own_show). Every operand
 * is evaluated once, in the order of the test; no header is included, because tests define macros before windows.h. */
extern void own_show(int line, const char *text, const void *l, int lsize, int lclass, const void *r, int rsize, int rclass, int kind);
#define OWN_SHOW(t, kind) own_show(__LINE__, t, &own_l, sizeof own_l, __builtin_classify_type(own_l), &own_r, sizeof own_r, __builtin_classify_type(own_r), kind)
#define OWN_CMP(l, op, r, t) __extension__ ({ __auto_type own_l = (l); __auto_type own_r = (r); int own_ok = own_l op own_r; if (!own_ok) OWN_SHOW(t, 0); own_ok; })
#define OWN_CMPK(l, op, r, t) __extension__ ({ __auto_type own_l = (l); int own_ok = own_l op (r); if (!own_ok) { __auto_type own_r = (r); OWN_SHOW(t, 0); } own_ok; })
#define OWN_VAL(l, t) __extension__ ({ __auto_type own_l = (l); int own_ok = !!own_l; if (!own_ok) { int own_r = 1; OWN_SHOW(t, 0); } own_ok; })
#define OWN_NOT(l, t) __extension__ ({ __auto_type own_l = (l); int own_ok = !own_l; if (!own_ok) { int own_r = 0; OWN_SHOW(t, 0); } own_ok; })
/* f(a, b) == 0 for strings (kind = size of a character) and !memcmp(a, b, n) (kind = -n) */
#define OWN_STR(e, a, b, t) __extension__ ({ int own_ok = !!(e); if (!own_ok) { const void *own_l = (const void *)(a), *own_r = (const void *)(b); OWN_SHOW(t, (int)sizeof *(a)); } own_ok; })
#define OWN_MEM(e, a, b, n, t) __extension__ ({ int own_ok = !!(e); if (!own_ok) { const void *own_l = (const void *)(a), *own_r = (const void *)(b); OWN_SHOW(t, -(int)(n)); } own_ok; })
