# Conformance tests

- `wine/`: Wine's conformance tests and what building them needs, imported unchanged by `gen/conformance/import.py` from
  the Wine version named in `wine/IMPORTED`. LGPL-2.1-or-later (`wine/COPYING.LIB`; every file keeps its header).
- `include/`: Titania's version of Wine's `wine/test.h` and Wine's generated `rmxftmpl.h` (LGPL-2.1-or-later).
- `titania/<dll>/<unit>.c`: Titania's own units (GPL-2.0-only, as the rest of Titania).
- `expected-<arch>.tsv`, `flaky.txt`, `status.txt`: expected results, see `docs/CONFORMANCE.md`.
- `windows-26100-<arch>.tsv`: Windows 11 26100 ground truth; `conformance.py run` treats lines failing there as `WINDRIFT` (never regressions) and warns `[WINEISM]` when Titania passes them.
- `windows-26100-i386-pops.tsv`: how many bytes each x86 export takes off the stack, read from the code of Windows 11's DLLs (`gen/gen_stack_bytes.py`); `tools/audit_abi.py --check-windows-pops` compares Titania's with it.
