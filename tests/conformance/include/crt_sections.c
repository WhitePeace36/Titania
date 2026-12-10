/* The ends of the CRT's initialiser and terminator tables, which Wine's CRT startup code walks: the linker sorts the
 * .CRT$ sections by name and so puts the entries of every object between them. */
typedef void (__cdecl *func)(void);
#define TABLE(a, z, sec_a, sec_z) \
    func a[] __attribute__((section(sec_a))) = { 0 }; func z[] __attribute__((section(sec_z))) = { 0 };
TABLE(__xi_a, __xi_z, ".CRT$XIA", ".CRT$XIZ")
TABLE(__xc_a, __xc_z, ".CRT$XCA", ".CRT$XCZ")
TABLE(__xt_a, __xt_z, ".CRT$XTA", ".CRT$XTZ")
