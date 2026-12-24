/* One argument onto a UTF-8 command line (malloc'd, *cl null at first) so that the C runtime and CommandLineToArgvW give it back
 * (src/process_env.cpp). */
#pragma once
#include <stddef.h>
void tt_append_arg(char **cl, size_t *len, const char *a);
