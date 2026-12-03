/* types shared by tests/cxxeh64.cpp and tests/cxxeh64_dll.cpp (each module has its own type descriptors) */
static int err_live, err_copies;
struct Err {
    int code;
    Err(int c) : code(c) { err_live++; }
    Err(const Err &o) : code(o.code + 1000) { err_live++; err_copies++; }
    ~Err() { err_live--; }
};
struct Base { int b; Base(int v) : b(v) {} virtual ~Base() {} };
struct Derived : Base { int d; Derived(int v) : Base(v), d(v * 2) {} };
struct Other { virtual ~Other() {} };
struct Pad { int pad[3]; virtual ~Pad() {} };
struct Multi : Pad, Base { int m; Multi() : Base(9), m(3) {} };
