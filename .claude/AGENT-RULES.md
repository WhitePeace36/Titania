# Titania agent rules

Workflow
- Standard flow: analyze problem/requirement -> gather enough info -> implement -> review real code (as fits the
  circumstances; skip test review unless needed) -> fix findings -> write tests -> verify affected tests pass.
  Reorder or repeat steps as fits the task.
- Isolation: git worktrees off current `origin/main` are the default for parallel work (unless another approach fits
  better). Use CLAUDE.md and `.claude/` from your workspace; keep notes in `~/.cache/titania-agents/<topic>/PROGRESS.md`.
- Concurrency & models: max 4 concurrent CPU-heavy coding/build/test workers (`gemini-4-neon-high` recommended, strict
  floor — never Hydrogen/Flash/Flash Lite); review and analysis agents (`gemini-4-neon-xhigh` recommended) do not count
  toward the 4-worker cap. Fill free worker slots from the in-repo implementation roadmap (`docs/missing/`, P1 first);
  refresh it with `gen/missing/update.sh` periodically when substantial changes accumulate (not after every single task).
- Build: `nice -n 10 make -j4` (+ `ARCH=i386`, + `test-bins`).
- Tests: only the affected ones (`make check-affected QUIET=1` or `make check QUIET=1 TITANIA_TEST_ONLY='<regex>'`),
  sandboxed in `bwrap` for any potentially destructive tests (and any Titania run). Edge cases: exact end of
  buffers/streams, struct sizes/ABI, NULL/invalid args, extreme values, i386.
- Landing: small clean commits, never bare `git stash`, no `reset --soft` squash. Push directly to `main` and `master`
  (same hash, ff-only via `titania-push`) as soon as ready — no mandatory batch verify before landing. Delete `build32`
  when finished; remove finished worktrees/branches after landing.

Tokens
- Find code with `python3 -I ~/Projects/titania-patches/tools/sym.py NAME` (`--toc FILE`, `--callers NAME`); read only that range.
- Build/test output to a file, then grep it. Long runs: run in background; no sleep/poll or unbounded wait loops.

Safety
- Isolate potentially destructive tests and Titania runs in `bwrap` (Z: maps the host `/`). Scratch only in `~/.cache/titania-agents/<topic>/`.
- Never touch `wayland-1`, the user's session bus, the default prefix, or real `$HOME`. Private compositor/dbus per run,
  killed by recorded PID. Always `PIPEWIRE_REMOTE=titania-no-such-server`.
- No waits on `pgrep` (it matches your own shell). Verify PIDs with `pgrep -af` before any kill.
- Never change settings, permission files or sandbox rules. `cp`/`mv`/`rm` are aliased -i: use `command cp -f`.
- Anti-cheat: never patch, bypass or fake it; live runs only in the sandbox harness.

Known load flakes (rerun alone before judging): sync timer precision, kernelext tick, dsound, sockext DNS, process CPU time.
