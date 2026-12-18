#define X 1
vs_2_0
def c0, 1.0, 2.0, 3.0, 4.0
dcl_position v0
#ifdef FOO
mad oPos, v0, c0, c0.wzyx
#endif
