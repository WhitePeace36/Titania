#!/usr/bin/env python3
"""Titania's tests on real Windows, on the Linux side: what to build and what to run.
pick.py targets SRC ARCH NAMES        make targets, one per line (NAMES: "all" or test names, comma-separated)
pick.py jobs SRC ARCH NAMES OUT.json  after the build: jobs, their marker and exit code from run_tests.sh, their files
pick.py selftest"""
import json, os, re, shlex, sys

HERE = os.path.dirname(os.path.abspath(__file__))
OK_ENV = {"TITANIA_STRICT", "TITANIA_TEST_HOOKS"}    # an argument run that needs more only makes sense with Titania
NO_ARG = re.compile(r"wayland|nobus|noportal|uac|msgbox|resume|suspend|loops|hidden|allowed|disabled|^off$|nogpu|"
                    r"no-ffmpeg|ring|reparent|debug|remote|startup|/dev/null|^wl$|fastfail|race|sound|stall|nolib|gdiwl|^\d+$|"
                    r"caserver|wixl|services|--child|relayfail|notoken|xarch|cross|forced|remapfail|registry|native|builtin")

SERVER = {"wininet": ["{http}", "{https}"], "winhttp": ["{http}", "{https}"], "wave_1353_heap_web_mailslot_siblings": ["{http}", "{https}"],
          "msxml": ["{http}", "{echo}"], "schannel": ["{echo}", "{chain}"]}   # ports of the servers run.py starts

def excluded():
    d = {}
    for l in open(os.path.join(HERE, "exclude.txt")):
        if l.strip() and not l.startswith("#"):
            n, g, why = l.rstrip("\n").split("\t")
            d[n] = (g, why)
    return d

def tests(src, names):
    allt = re.search(r"^TESTS := (.*)$", open(os.path.join(src, "Makefile")).read(), re.M).group(1).split()
    ex = excluded()
    unknown = set(ex) - set(allt)
    if unknown:
        sys.exit("exclude.txt names no test: %s" % sorted(unknown))
    pick = allt if names == "all" else names.split(",")
    if set(pick) - set(allt):
        sys.exit("no such test: %s" % sorted(set(pick) - set(allt)))
    return [t for t in dict.fromkeys(pick) if ex.get(t, ("",))[0] in ("", "last")], ex

def parse_run(line):
    """run "name" "marker" [rc=N] [skip=..] [env ..] ../titania X.exe args -> (exe, args, marker, rc, env names) or None"""
    if not re.match(r"\s*(run|run_serial|run_dxvk) \"", line):
        return None
    try:
        a = shlex.split(line.strip(), comments=True)
    except ValueError:
        return None
    marker, rest, rc, env = a[2], a[3:], 0, []
    while rest and re.match(r"(rc|skip)=", rest[0]):
        if rest[0].startswith("rc="):
            rc = int(rest[0][3:])
        rest = rest[1:]
    if rest and rest[0] == "env":
        rest = rest[1:]
        while rest and "=" in rest[0]:
            env.append(rest[0].split("=")[0]); rest = rest[1:]
    if len(rest) < 2 or rest[0] != "../titania" or not rest[1].endswith(".exe") or any("$" in x or x in "|;&&" for x in rest):
        return None
    return rest[1][:-4], rest[2:], marker, rc, env

def tokens(data):
    t = set(re.findall(rb"[A-Za-z0-9_.\-]{4,}", data))
    t |= {x.replace(b"\0", b"") for x in re.findall(rb"(?:[A-Za-z0-9_.\-]\0){4,}", data)}
    return {x.decode().lower() for x in t}

def main():
    if sys.argv[1] == "selftest":
        assert parse_run('run "a (b)" "A OK" rc=3 env TITANIA_STRICT=1 ../titania x.exe -q "1 2"') == ("x", ["-q", "1 2"], "A OK", 3, ["TITANIA_STRICT"])
        assert parse_run('run "a" "A OK" sh -c "../titania x.exe"') is None and parse_run('run "a" "A" ../titania x.exe "$P"') is None
        assert "fakedll.dll" in tokens(b"\1\0f\0a\0k\0e\0d\0l\0l\0.\0d\0l\0l\0\0\0") and "ab.exe" in tokens(b"\1ab.exe\0")
        print("pick.py selftest OK"); return
    src, arch, names = sys.argv[2:5]
    build = "build32" if arch == "x86" else "build"
    pick, ex = tests(src, names)
    if sys.argv[1] == "targets":
        print("\n".join("%s/tests/%s.exe" % (build, t) for t in pick)); return
    root = os.path.join(src, build, "tests")
    files = {}
    for d, _, fs in os.walk(root):
        for f in fs:
            rel = os.path.relpath(os.path.join(d, f), root).replace("\\", "/")
            if not f.endswith((".o", ".a", ".def", ".d", ".so", ".c", ".h", ".rc")):
                files.setdefault(f.lower(), []).append(rel)
    markers, jobs = {}, []
    for line in open(os.path.join(src, "tests/run_tests.sh")):
        r = parse_run(line)
        if r and "/" not in r[0] and r[0] in pick:
            key = (r[0], tuple(r[1]))
            if key not in markers and (not r[1] or (set(r[4]) <= OK_ENV and not any(NO_ARG.search(x) for x in r[1]))):
                markers[key] = r[2:4]
    for t in pick:
        if not os.path.exists(os.path.join(root, t + ".exe")):
            jobs.append(dict(exe=t, args=[], missing=1)); continue
        data = open(os.path.join(root, t + ".exe"), "rb").read()
        need, tok = set(), tokens(data)
        for x in tok:
            for f in files.get(x, []) + files.get(x + ".dll", []):
                if "/" in f and f.split("/")[0].lower() not in tok:
                    continue
                need.add(f)
                if "/" in f:                          # fixture directories go together
                    need |= {g for v in files.values() for g in v if g.startswith(f.rsplit("/", 1)[0] + "/")}
        need.discard(t + ".exe")
        for (e, a), (m, rc) in list(markers.items()) + ([((t, ()), (None, 0))] if (t, ()) not in markers else []):
            if e == t:
                jobs.append(dict(exe=t, args=list(a) or SERVER.get(t, []), marker=m, rc=rc, last=int(ex.get(t, ("",))[0] == "last"), files=sorted(need)))
    json.dump(jobs, open(sys.argv[5], "w"), indent=0)
    print("%d programs, %d jobs, not built: %s" % (len(pick), len(jobs), [j["exe"] for j in jobs if j.get("missing")]))

if __name__ == "__main__":
    main()
