#!/usr/bin/env python3
"""show.py SRC GCC LIST: rewrites the failing checks named in LIST (lines "file.c:123", or
"file.c:*" for all) in SRC/tests so that they also print
the values they compare (own_show.h). A line that no longer compiles gets its old text back.   show.py selftest"""
import collections, multiprocessing, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CONST = re.compile(r"^\(*\s*(?:\([\w\s*]+\)\s*)*-?[\w.]+\s*\)*$")

def skip(s, i):
    """end of the string, character or comment that starts at i, else i"""
    if s[i] in "\"'":
        q, i = s[i], i + 1
        while s[i] != q:
            i += 2 if s[i] == "\\" else 1
        return i + 1
    if s.startswith("/*", i): return s.index("*/", i) + 2
    if s.startswith("//", i):
        e = s.find("\n", i); return e if e >= 0 else len(s)
    return i

def top(s, seps):
    """splits s at the separators outside of brackets: [(piece, separator after it)]"""
    out, depth, i, a = [], 0, 0, 0
    while i < len(s):
        j = skip(s, i)
        if j != i: i = j; continue
        if s[i] in "([{": depth += 1
        elif s[i] in ")]}": depth -= 1
        elif not depth:
            m = next((x for x in seps if s.startswith(x, i)), None)
            if m and not (m in "<>" and (s[i - 1] in "-<>" or s[i + 1:i + 2] in ("<", ">"))) :
                out.append((s[a:i], m)); i += len(m); a = i; continue
        i += 1
    return out + [(s[a:], "")]

def quote(t):
    return '"' + re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/", "", t, flags=re.S)).strip().replace("\\", "\\\\").replace('"', '\\"')[:250].rstrip("\\") + '"'

def nl(old, new):
    """as many line ends as before, so that __LINE__ of what follows stays"""
    return new + "\n" * (old.count("\n") - new.count("\n"))

def term(t):
    c = t.strip()
    if not c or "#" in c or "{" in c: return t
    for op in ("||", "&&"):
        p = top(c, [op])
        if len(p) > 1: return "(" + op.join(term(x) for x, _ in p) + ")"
    if c[0] == "(" and len(top(c[1:-1], [")"])) == 1 and c[-1] == ")" and closing(c, 0) == len(c) - 1:
        return nl(t, "(" + term(c[1:-1]) + ")")
    if len(top(c, ["?", ","])) > 1: return t
    q = quote(c)
    m = re.match(r"^(!?)\s*((?:l?str|wcs|_wcs|_str|lstr|_mbs|mem)\w*cmp\w*)\s*\(", c)
    if m:
        e = closing(c, m.end() - 1)
        a = [x.strip() for x, _ in top(c[m.end():e], [","])]
        rest = c[e + 1:].strip()
        if (m.group(1) and not rest) or (not m.group(1) and re.match(r"^==\s*0$", rest)):
            if m.group(2).startswith("mem"): return nl(t, "OWN_MEM(%s, %s, %s, %s, %s)" % (c, a[0], a[1], a[2], q)) if len(a) == 3 else t
            return nl(t, "OWN_STR(%s, %s, %s, %s)" % (c, a[0], a[1], q)) if len(a) >= 2 else t
    p = top(c, ["==", "!=", "<=", ">=", "<", ">"])
    if len(p) == 2:
        l, op, r = p[0][0], p[0][1], p[1][0]
        if len(top(l + r, ["&&", "||"])) > 1 or any(len(top(x, ["="])) > 1 for x in (l, r)): return t
        return nl(t, "%s(%s, %s, %s, %s)" % ("OWN_CMPK" if CONST.match(r.strip()) else "OWN_CMP", l, op, r, q))
    if len(p) > 2: return t
    if c[0] == "!" and len(top(c[1:], ["|", "&", "+", "-", "*", "/", "%", "^"])) == 1: return nl(t, "OWN_NOT(%s, %s)" % (c[1:], q))
    return nl(t, "OWN_VAL(%s, %s)" % (c, q))

def closing(s, i):
    d = 0
    while True:
        j = skip(s, i)
        if j != i: i = j; continue
        if s[i] in "([{": d += 1
        elif s[i] in ")]}":
            d -= 1
            if not d: return i
        i += 1

def cond_macros(s):
    r = set()
    for m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+(\w+)\(\s*(\w+)[^)]*\)((?:[^\n\\]|\\.|\\\n)*)", s, re.M):
        if re.search(r"(?:!|\bif)\s*\(\s*%s\s*\)" % m.group(2), m.group(3)): r.add(m.group(1))
    return r

def rewrite(s, lines):
    """the new text and the lines that were rewritten"""
    macros, done, edits = cond_macros(s), set(), []
    if not macros: return s, done
    # an early "if (fails) return": the checks behind it run as well
    for m in re.finditer(r"\bif \(((?:g_)?fail(?:s|ures|ed)?)\)(?= *(?:\{ *)?(?:printf\([^\n]*?\); *)?(?:return|goto|exit)\b)", s):
        if s.count("\n", m.end()) > 30: edits.append((m.start(1), m.end(1), "0"))
    starts = [0]
    for m in re.finditer("\n", s): starts.append(m.end())
    pat = re.compile(r"\b(" + "|".join(sorted(macros)) + r")\s*\(")
    for ln in sorted(lines):
        if ln < 1 or ln >= len(starts): continue
        for m in pat.finditer(s, starts[max(0, ln - 25)], starts[ln]):
            if s.rfind("#define", starts[s.count("\n", 0, m.start())], m.start()) >= 0: continue
            try: e = closing(s, m.end() - 1)
            except (IndexError, ValueError): continue
            if not (m.start() < starts[ln] and e >= starts[ln - 1]): continue
            a = top(s[m.end():e], [","])[0][0]
            try: new = term(a)
            except (IndexError, ValueError): continue
            if new != a and (m.end(), m.end() + len(a), new) not in edits: edits.append((m.end(), m.end() + len(a), new)); done.add(ln)
    for b, e, new in sorted(edits, reverse=True): s = s[:b] + new + s[e:]
    return s, done

def main():
    if sys.argv[1] == "selftest":
        assert term('!f(1, "a,&&b") && GetLastError() == 87') == '(OWN_NOT(f(1, "a,&&b"), "!f(1, \\"a,&&b\\")")&&OWN_CMPK(GetLastError() , ==,  87, "GetLastError() == 87"))'
        assert term("!strcmp(a, b)") == 'OWN_STR(!strcmp(a, b), a, b, "!strcmp(a, b)")' and term("p->x > 3").startswith("OWN_CMPK(p->x , >,")
        assert term("(a = f()) == 3").startswith("OWN_CMPK(") and term("a ? b : c") == "a ? b : c"
        s, d = rewrite("#define CHECK(c) do { if (!(c)) x(); } while (0)\nint f(void) {\n    CHECK(g() ==\n     4);\n}\n", {4})
        assert "if (0) return" in rewrite("#define CHECK(c) if (!(c)) x()\nif (fails) return;" + "\n" * 40, set())[0]
        assert d == {4} and s.count("\n") == 5 and "OWN_CMPK" in s
        print("show.py selftest OK"); return
    src, gcc, lst = sys.argv[1:4]
    want = collections.defaultdict(set)
    for l in open(lst):
        m = re.match(r"([\w.-]+\.c):(\d+|\*)", l)
        if m: want[m.group(1)].add(0 if m.group(2) == "*" else int(m.group(2)))
    with multiprocessing.Pool() as pool:
        r = pool.starmap(one, [(src, gcc, f, lines) for f, lines in sorted(want.items())], 1)
    print("\n".join(x for x, _ in r))
    print("show.py: %d lines in %d files" % (sum(n for _, n in r), len(r)))

def one(src, gcc, f, lines):
    path = os.path.join(src, "tests", f)
    if not os.path.exists(path): return "%s: no such file" % f, 0
    old = open(path, encoding="utf-8", errors="surrogateescape").read()
    if 0 in lines: lines = set(range(1, old.count("\n") + 1))
    for attempt in range(6):
        new, done = rewrite(old, lines)
        if new == old: break
        open(path, "w", encoding="utf-8", errors="surrogateescape").write('#include "%s/own_show.h"\n#line 1 "tests/%s"\n' % (HERE, f) + new)
        r = subprocess.run([gcc, "-fsyntax-only", "-w", "-fmax-errors=0", "-Ithird_party/vulkan", "tests/" + f], cwd=src, capture_output=True, text=True, errors="replace")
        if not r.returncode: break
        bad = {int(x) for x in re.findall(r"tests/%s:(\d+):\d+:" % re.escape(f), r.stderr)}   # also the "in expansion of macro" lines
        near = {x for x in done if any(abs(x - b) <= 1 for b in bad)} if attempt < 4 else done
        lines = lines - (near or done)
    else: new = old
    if new == old: open(path, "w", encoding="utf-8", errors="surrogateescape").write(old)
    return "%s: %d lines" % (f, len(done) if new != old else 0), len(done) if new != old else 0

if __name__ == "__main__":
    main()
