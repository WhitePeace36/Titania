# Conformance tests

`tests/conformance/` holds the tests that say what Windows does: Wine's, for every DLL and program it tests
(`wine/`, unchanged), and Titania's own in the same form (`titania/<dll>/<unit>.c`). They are built with mingw, run one
unit at a time in a sandbox (`gen/wtest/run.py`: read-only host, throw-away prefix, no network, private headless
Weston, software Vulkan) and compared with the expected results in `tests/conformance/expected-<arch>.tsv`.

## Run

```sh
make conformance DLL=ntdll                  # build the tests of ntdll (not Titania) and run them; exit 1 when something got worse
make conformance DLL="ntdll user32" ARCH=i386
make conformance DLL=kernel32 UNIT=file     # one unit; its output: build/conformance/run/x86_64/kernel32/file.txt
make conformance DLL=changed                # what the changed source files can affect (before a landing)
make conformance DLL=all                    # everything: an hour per architecture
make conformance DLL=ntdll TITANIA=/path/build/titania    # another Titania than build/titania
make conformance DLL=ntdll REPEAT=4         # run each unit 4 times, put what differs on tests/conformance/flaky.txt
```

A unit got **worse** when its status dropped (ok, failures, crash or time-out), a line fails that did not fail before, or
it made less than half of its checks. It is run a second time before that counts. `missing` (Titania has no such
DLL) and `deferred` (`tests/conformance/status.txt`) are not failures.

## Record new results

`make conformance-update [DLL=...] [ARCH=i386]` writes the results of the last `make conformance` runs to
`expected-<arch>.tsv`. Do it after a fix, so that the fix cannot be lost again, and commit it with the fix.

## Write a unit

Add `tests/conformance/titania/<dll>/<unit>.c`; nothing else is needed (a new `<dll>` directory is found by itself):

```c
#include <windows.h>
#include "wine/test.h"

START_TEST(unit)      /* the file's name without .c */
{
    ok( GetTickCount() != 0, "no ticks\n" );
}
```

- The expected behaviour is Windows 10/11's. `ok`, `skip`, `trace`, `winetest_push_context` as in Wine;
  `todo_wine` and `broken()` do nothing. Failing checks stay failing (the expected results hold them).
- Headers are Wine's (`wine/include`), the imports of the common DLLs and of `<dll>` itself are linked. Anything else:
  a `Makefile.in` next to the unit with Wine's variables (`IMPORTS = d3d11 dxgi`, `EXTRADEFS`).
- Then `make conformance DLL=<dll> UNIT=<unit>` for both architectures and `make conformance-update`.

## Coverage

`make conformance-coverage [DLL=ntdll]` runs the units with a call counter (`TITANIA_RELAY=count`) and lists the exports no
test checks in `docs/conformance/<dll>.txt`: `untested`, `called` (something called it on the way, no test names it: it
proves little), `not reached` (a unit names it, the call was not seen). A third column, written by hand, says
why one cannot be tested. The table (core and network DLLs):

<!-- coverage: make conformance-coverage -->
<!-- end of coverage -->

## Import a newer Wine

`gen/conformance/import.py <wine checkout>` replaces `tests/conformance/wine/`: the tests and what building them needs (the
headers and IDL files they include, the C parts of the libraries they link, the `.spec` files of the DLLs). The
files are never edited; `gen/conformance/mk.py` makes the build rules from Wine's `Makefile.in` files, and
`tests/conformance/include/wine/test.h` is Titania's version of Wine's test header (port its changes by hand).
Then `make conformance DLL=all` for both architectures and `make conformance-update`.

## Results

`make conformance-doc` remakes this table from the expected results.

<!-- table: make conformance-doc -->
<!-- end of table -->
