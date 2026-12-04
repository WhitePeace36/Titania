# Titania agent rules (every brief)

Work
- Your worktree comes from the current origin/main; its CLAUDE.md and .claude/ files are the rules (never the
  maintainer's checkout). If the coordinator says they changed, rebase and re-read.
- Only your worktree. Small commits, no push, never bare `git stash`. Notes in ~/.cache/titania-agents/<topic>/PROGRESS.md.
- Build: `nice -n 10 make -j4` (+ `ARCH=i386`, + `test-bins`).
- Tests: only the affected ones (`make check-affected QUIET=1` or `make check QUIET=1 TITANIA_TEST_ONLY='<regex>'`),
  sandboxed. Edge cases: exact end of buffers/streams, every struct size, NULL/invalid args, extreme values, i386.
- Deliver: rebase on origin/main, check `git diff --stat origin/main HEAD` lists only your files (never
  `reset --soft` squash), `git format-patch origin/main --stdout > ~/Projects/titania-patches/2026-11-29-r2/<NN>-<topic>.mbox`.
  Report briefly: commits, tests + counts, open items, mbox path. Delete build32 at the end.

Tokens
- Find code with `python3 -I ~/Projects/titania-patches/tools/sym.py NAME` (`--toc FILE`, `--callers NAME`); read only that range.
- Build/test output to a file, then grep it. Long runs: run_in_background; no sleep/poll or unbounded wait loops.

Safety
- Never run Titania (and never delete/move tests) outside bwrap: Z: is the host /. Scratch only in ~/.cache/titania-agents/<topic>/.
- Never touch wayland-1, the user's session bus, the default prefix or the real $HOME. Private compositor/dbus per run,
  killed by recorded PID. Always `PIPEWIRE_REMOTE=titania-no-such-server`.
- No waits on `pgrep` (it matches your own shell). Verify PIDs with `pgrep -af` before any kill.
- Never change settings, permission files or sandbox rules. `cp`/`mv`/`rm` are aliased -i: use `command cp -f`.
- Anti-cheat: never patch, bypass or fake it; live runs only in the sandbox harness.

Known load flakes (rerun alone before judging): sync timer precision, kernelext tick, dsound, sockext DNS, process CPU time.
