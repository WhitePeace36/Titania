#!/usr/bin/env python3
"""Whole-codebase i386 ABI, stdcall/cdecl arity, and alignment audit for Titania.

Two codebase-wide static checks:
  (A) i386 calling-convention & arity audit (--check-arity):
      Extracts EVERY exported function from the compiled build32/titania ELF
      (reading all tt_tab_* / tt_export_table entries directly from the linked
      binary), disassembles its compiled i386 stack-pop byte count (ret / ret $N,
      following tail jumps), extracts its DWARF formal parameter types/sizes and
      return type, and cross-checks every export against Wine upstream .spec
      files (int64/double = 8 bytes, int128 = 16 bytes, stdcall/cdecl/varargs/
      thiscall/fastcall, plus i386 struct-return sret hazards).
  (B) Alignment & packed-struct audit (--check-align, --check-packed-warnings):
      - Scans all src/*.S and inline __asm__/asm blocks in src/ and include/ for
        calls to C/host code or aligned SIMD/FPU ops (movaps/movdqa/fxsave/
        fxrstor/...) without 16-byte stack alignment or alignment bounce guards.
      - Inspects DWARF struct layouts in build32/titania for non-packed structs
        with 64-bit fields (int64/uint64/double) at offset % 8 != 0 or missing
        8-byte trailing padding (Linux i386 4-byte vs Windows i386 8-byte ABI).
      - Checks compilation across src/ with -Waddress-of-packed-member and
        -Wpacked-not-aligned.

  (C) Windows' own numbers (--check-windows-pops, needs neither DWARF nor Wine):
      what each export takes off the i386 stack against the numbers read from the code of Windows 11's DLLs
      (tests/conformance/windows-26100-i386-pops.tsv, gen/gen_stack_bytes.py), and the counts of win32u_table.inc and
      syscall_table.inc, which the system call stubs pop. tools/stack_bytes_known.tsv lists the differences that are
      known and why they are left; the list only gets shorter: a new difference fails, and so does a line that is right now.

Usage:
  tools/audit_abi.py [options]
  tools/audit_abi.py --binary build32/titania \\
      --wine-specs /home/timon/Projects/titania-deps/wine-upstream/src/dlls \\
      --report /tmp/audit_report.txt
"""
import argparse
import concurrent.futures
import contextlib
import fcntl
import glob
import mmap
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Helpers: ELF32 parsing & TT_EXPORTS extraction
# ---------------------------------------------------------------------------

SHT_SYMTAB = 2
SHT_NOBITS = 8
STT_FUNC = 2
STT_OBJECT = 1


class Elf32:
    """Minimal ELF32 little-endian reader for build32/titania."""

    def __init__(self, path: str):
        self.path = path
        with open(path, 'rb') as f:
            if os.fstat(f.fileno()).st_size < 52:
                raise ValueError(f'{path}: not a 32-bit little-endian ELF')
            self.data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            if self.data[:4] != b'\x7fELF' or self.data[4] != 1 or self.data[5] != 1:
                raise ValueError(f'{path}: not a 32-bit little-endian ELF')
            e_machine = struct.unpack_from('<H', self.data, 18)[0]
            if e_machine != 3:
                raise ValueError(f'{path}: not EM_386 (machine={e_machine})')
            e_shoff = struct.unpack_from('<I', self.data, 32)[0]
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', self.data, 46)
            raw_secs = []
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                sh = struct.unpack_from('<IIIIIIIIII', self.data, off)
                raw_secs.append(sh)
            shstr_off = raw_secs[e_shstrndx][4]
            self.sections = []
            self.sec_by_name = {}
            for sh in raw_secs:
                name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = sh
                end = self.data.find(b'\0', shstr_off + name_off)
                if end < 0:
                    raise ValueError(f'{path}: unterminated section name')
                name = self.data[shstr_off + name_off:end].decode('utf-8', 'replace')
                sec = dict(
                    name=name, type=sh_type, flags=sh_flags, addr=sh_addr,
                    offset=sh_offset, size=sh_size, link=sh_link, info=sh_info,
                    entsize=sh_entsize,
                )
                self.sections.append(sec)
                self.sec_by_name[name] = sec
            self.load_secs = [
                s for s in self.sections
                if s['addr'] and s['size'] and s['type'] != SHT_NOBITS
            ]
            self.symbols = self._parse_symtab()
            self.func_by_addr = {}
        except BaseException:
            self.close()
            raise

    def close(self):
        if getattr(self, 'data', None) is not None:
            self.data.close()
            self.data = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def va_to_off(self, va: int):
        for s in self.load_secs:
            if s['addr'] <= va < s['addr'] + s['size']:
                return s['offset'] + (va - s['addr'])
        return None

    def read_u32(self, va: int):
        off = self.va_to_off(va)
        if off is None or off + 4 > len(self.data):
            return None
        return struct.unpack_from('<I', self.data, off)[0]

    def read_cstr(self, va: int):
        off = self.va_to_off(va)
        if off is None:
            return None
        end = self.data.find(b'\0', off)
        if end < 0:
            return None
        return self.data[off:end].decode('utf-8', 'replace')

    def _parse_symtab(self):
        symtab = self.sec_by_name.get('.symtab')
        if not symtab:
            raise ValueError(f'{self.path}: missing .symtab (binary stripped?)')
        strtab = self.sections[symtab['link']]
        str_base = strtab['offset']
        syms = []
        entsize = symtab['entsize'] or 16
        n = symtab['size'] // entsize
        for i in range(n):
            off = symtab['offset'] + i * entsize
            st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from('<IIIBBH', self.data, off)
            if not st_name:
                continue
            end = self.data.find(b'\0', str_base + st_name)
            if end < 0:
                raise ValueError(f'{self.path}: unterminated symbol name')
            name = self.data[str_base + st_name:end].decode('utf-8', 'replace')
            syms.append((name, st_value, st_size, st_info & 0xf, st_shndx))
        return syms


@dataclass
class ExportEntry:
    dll: str
    name: str
    fn_va: int
    table_sym: str
    mangled: str = ''
    demangled: str = ''
    src_loc: str = ''


def batch_cppfilt(names):
    if not names:
        return {}
    uniq = sorted(set(names))
    p = subprocess.run(['c++filt'], input='\n'.join(uniq) + '\n',
                       stdout=subprocess.PIPE, text=True, check=True)
    out = p.stdout.splitlines()
    return dict(zip(uniq, out))


_ADDR2LINE_LOCK_PATH = '/tmp/titania-audit-abi.lock'


def _lock_held_by_lineage(fd: int) -> bool:
    """True if this process or an ancestor already holds an exclusive flock on fd's inode."""
    try:
        st = os.fstat(fd)
        target = (st.st_dev, st.st_ino)
        # 1. Check inherited fds (covers `flock <file> cmd` and `(flock 9; cmd) 9><file>`)
        for name in os.listdir('/proc/self/fd'):
            if int(name) == fd:
                continue
            try:
                fst = os.stat(f'/proc/self/fd/{name}')
                if (fst.st_dev, fst.st_ino) == target:
                    with open(f'/proc/self/fdinfo/{name}', encoding='utf-8') as f:
                        for line in f:
                            if line.startswith('lock:') and 'FLOCK' in line and 'WRITE' in line:
                                return True
            except OSError:
                continue
        # 2. Check /proc/locks against ancestor PIDs (covers `flock -o <file> cmd`)
        ancestors = set()
        pid = os.getpid()
        while pid > 0 and pid not in ancestors:
            ancestors.add(pid)
            ppid = 0
            try:
                with open(f'/proc/{pid}/status', encoding='utf-8') as f:
                    for line in f:
                        if line.startswith('PPid:'):
                            ppid = int(line.split()[1])
                            break
            except (OSError, ValueError):
                break
            pid = ppid
        dev_ino = f'{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}'
        with open('/proc/locks', encoding='utf-8') as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 6 and parts[1] == 'FLOCK' and parts[3] == 'WRITE' and parts[5] == dev_ino:
                    if int(parts[4]) in ancestors:
                        return True
    except (OSError, ValueError):
        pass
    return False


@contextlib.contextmanager
def _addr2line_lock(path: str = _ADDR2LINE_LOCK_PATH):
    """Serialize heavy addr2line runs across concurrent audit_abi.py processes without self-deadlock."""
    fd = None
    acquired = False
    try:
        try:
            fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o666)
        except OSError:
            fd = None
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except BlockingIOError:
                if not _lock_held_by_lineage(fd):
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    acquired = True
        yield
    finally:
        if fd is not None:
            if acquired:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass


def batch_addr2line(binary, addrs):
    if not addrs:
        return {}
    uniq = sorted(set(addrs))
    inp = '\n'.join(f'{a:#x}' for a in uniq) + '\n'
    with _addr2line_lock():
        p = subprocess.run(['addr2line', '-e', binary, '-f', '-C'],
                           input=inp, stdout=subprocess.PIPE, text=True, check=True)
    lines = p.stdout.splitlines()
    res = {}
    for i, a in enumerate(uniq):
        if 2 * i + 1 < len(lines):
            fn = lines[2 * i]
            loc = lines[2 * i + 1]
            res[a] = (fn, loc)
    return res


def resolve_export_details(binary: str, src_dir: str, exports):
    """Lazily resolve demangled names and source file:line only for reported exports."""
    need_dem = [e for e in exports if not e.demangled]
    if need_dem:
        demap = batch_cppfilt([e.mangled for e in need_dem])
        for e in need_dem:
            e.demangled = demap.get(e.mangled, e.mangled)
    need_loc = [e for e in exports if not e.src_loc]
    if need_loc and binary:
        locmap = batch_addr2line(binary, [e.fn_va for e in need_loc])
        cwd_prefix = (os.path.abspath(os.path.join(src_dir, '..')) + os.sep) if src_dir else ''
        for e in need_loc:
            _, loc = locmap.get(e.fn_va, ('', '??:0'))
            if cwd_prefix and loc.startswith(cwd_prefix):
                loc = loc[len(cwd_prefix):]
            e.src_loc = loc


def extract_exports_elf32(elf: Elf32, src_dir: str):
    """Extract every static tt_export_table (TT_EXPORTS + known static tables) from ELF32."""
    # Map function addresses -> mangled symbol names
    func_by_addr = defaultdict(list)
    table_syms = []
    special_tables = ('w32_export_tab', 'adl_stub_table', 'icu_tables', 'vk_table')
    for name, val, size, st_type, shndx in elf.symbols:
        if val and (st_type == STT_FUNC or (st_type == 0 and shndx != 0)):
            func_by_addr[val].append(name)
        if val and ('tt_tab_' in name or any(sp in name for sp in special_tables)):
            if size >= 16 and size % 16 == 0:
                table_syms.append((name, val, size))

    exports = []
    tables_read = 0
    dynamic_tables = []
    for tname, tva, tsize in table_syms:
        # Handle single tt_export_table (16 bytes) or array like icu_tables (N * 16 bytes)
        for off in range(0, tsize, 16):
            va = tva + off
            dll_va = elf.read_u32(va)
            exp_va = elf.read_u32(va + 4)
            count = elf.read_u32(va + 8)
            if not dll_va or not exp_va or not count or count > 50000:
                if off == 0 and ('tt_tab_' not in tname):
                    dynamic_tables.append(tname)
                continue
            dll = elf.read_cstr(dll_va)
            if not dll:
                continue
            dll_norm = re.sub(r'\.dll$', '', dll.lower())
            tables_read += 1
            for i in range(count):
                nva = elf.read_u32(exp_va + 8 * i)
                fva = elf.read_u32(exp_va + 8 * i + 4)
                if not nva or not fva:
                    continue
                ename = elf.read_cstr(nva)
                if not ename:
                    continue
                cands = func_by_addr.get(fva, [])
                mangled = cands[0] if cands else f'sub_{fva:x}'
                exports.append(ExportEntry(dll=dll_norm, name=ename, fn_va=fva,
                                           table_sym=tname, mangled=mangled))

    elf.func_by_addr = func_by_addr

    # Cross-check against source TT_EXPORTS count
    src_tt_count = 0
    for fn in glob.glob(os.path.join(src_dir, '*.cpp')):
        txt = open(fn, encoding='utf-8', errors='replace').read()
        src_tt_count += len(re.findall(r'\bTT_EXPORTS\s*\(', txt))

    return exports, tables_read, src_tt_count, dynamic_tables


# ---------------------------------------------------------------------------
# Disassembly scanner (ret $N & register-arg heuristic)
# ---------------------------------------------------------------------------

HDR_RE = re.compile(r'^([0-9a-f]+) <(.*)>:$')
INS_RE = re.compile(r'^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$')
SYM_TARGET_RE = re.compile(r'^(?:0x)?([0-9a-f]+) <([^>+]*)>$')
JMP_OPS = {
    'jmp', 'jmpl', 'je', 'jne', 'jz', 'jnz', 'ja', 'jae', 'jb', 'jbe',
    'jg', 'jge', 'jl', 'jle', 'js', 'jns', 'jo', 'jno', 'jp', 'jnp',
}


@dataclass
class DisasmFunc:
    addr: int
    name: str
    pops: set = field(default_factory=set)
    tail_targets: set = field(default_factory=set)
    indirect_jmp: bool = False
    head_insns: list = field(default_factory=list)


def _parse_objdump_stream(stream, by_addr: dict, keep_head_addrs=None):
    cur = None
    for line in stream:
        m = HDR_RE.match(line)
        if m:
            addr = int(m.group(1), 16)
            cur = DisasmFunc(addr=addr, name=m.group(2))
            by_addr[addr] = cur
            continue
        if cur is None:
            continue
        m = INS_RE.match(line)
        if not m:
            continue
        op, arg = m.group(2), m.group(3).split('#', 1)[0].strip()
        if (keep_head_addrs is None or cur.addr in keep_head_addrs) and len(cur.head_insns) < 24:
            cur.head_insns.append((op, arg))
        if op in ('ret', 'retl', 'retw'):
            cur.pops.add(int(arg[1:], 16) if arg.startswith('$') else 0)
        elif op in JMP_OPS:
            if arg.startswith('*'):
                cur.indirect_jmp = True
            else:
                t = SYM_TARGET_RE.match(arg)
                if t:
                    tgt = int(t.group(1), 16)
                    if tgt != cur.addr:
                        cur.tail_targets.add(tgt)


def scan_disasm_i386(binary: str, target_addrs=None, sym_by_addr=None, keep_head_addrs=None):
    """Disassemble build32/titania and map function start addr -> DisasmFunc."""
    env = dict(os.environ, LC_ALL='C')
    by_addr = {}
    llvm_objdump = shutil.which('llvm-objdump')
    if target_addrs is not None and sym_by_addr is not None and llvm_objdump:
        pending = set(target_addrs)
        queried = set()
        for _ in range(9):  # initial targets + up to 8 tail-jump hops (matches resolve_pops)
            syms = sorted({s for a in pending if a not in by_addr for s in sym_by_addr.get(a, ())})
            queried |= pending
            if syms:
                rpath = None
                try:
                    with tempfile.NamedTemporaryFile('w', encoding='utf-8', delete=False) as tf:
                        tf.write('--disassemble-symbols=' + ','.join(syms) + '\n')
                        rpath = tf.name
                    with subprocess.Popen(
                        [llvm_objdump, '-d', '--no-show-raw-insn', '@' + rpath, binary],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                        encoding='utf-8', errors='replace', bufsize=1 << 20, env=env,
                    ) as p:
                        _parse_objdump_stream(p.stdout, by_addr, keep_head_addrs)
                    if p.returncode != 0:
                        by_addr.clear()
                        break
                finally:
                    if rpath:
                        try:
                            os.unlink(rpath)
                        except OSError:
                            pass
            pending = {
                tgt for a in pending
                if a in by_addr and not by_addr[a].pops
                for tgt in by_addr[a].tail_targets
                if tgt not in queried
            }
            if not pending:
                break
        if by_addr or not target_addrs:
            return by_addr
    with subprocess.Popen(['objdump', '-d', '--no-show-raw-insn', binary],
                          stdout=subprocess.PIPE, encoding='utf-8', errors='replace', bufsize=1 << 20, env=env) as p:
        _parse_objdump_stream(p.stdout, by_addr, keep_head_addrs)
    return by_addr


def resolve_pops(addr: int, by_addr: dict, visited=None, depth=0):
    f = by_addr.get(addr)
    if f is None or depth > 8:
        return set()
    if f.pops:
        return set(f.pops)
    if visited is None:
        visited = set()
    visited.add(addr)
    res = set()
    for tgt in f.tail_targets:
        if tgt not in visited and tgt in by_addr:
            res |= resolve_pops(tgt, by_addr, visited, depth + 1)
    return res


def disasm_reads_reg_before_write(f: DisasmFunc, reg: str):
    """Heuristic: does the function prologue read %ecx/%edx (or %cx/%cl/%dx/%dl) before writing it?"""
    if not f:
        return None
    subregs = {
        'ecx': ('%ecx', '%cx', '%cl', '%ch'),
        'edx': ('%edx', '%dx', '%dl', '%dh'),
    }[reg]

    def mentions(s):
        return any(r in s for r in subregs)

    for op, arg in f.head_insns:
        if op in ('endbr32', 'nop', 'nopw', 'nopl'):
            continue
        if op in ('call', 'calll') and '__x86.get_pc_thunk' in arg:
            continue
        if op in ('call', 'calll', 'ret', 'retl', 'jmp', 'jmpl'):
            return False
        if not mentions(arg):
            continue
        # AT&T syntax: op src, dst (or single operand)
        if op in ('xor', 'xorl', 'xorw', 'xorb', 'sub', 'subl', 'subw', 'subb'):
            parts = [x.strip() for x in arg.split(',')]
            if len(parts) == 2 and parts[0] == parts[1] and parts[0] in subregs:
                return False  # xor %ecx, %ecx = write (zero)
        if op in ('push', 'pushl', 'pushw', 'cmp', 'cmpl', 'cmpw', 'cmpb', 'test', 'testl', 'testw', 'testb'):
            return True
        if op in ('pop', 'popl', 'popw'):
            return False
        parts = [x.strip() for x in arg.split(',')]
        if len(parts) == 2:
            src, dst = parts
            # If src mentions reg -> read! If dst is memory like (%ecx) -> read!
            if mentions(src):
                return True
            if mentions(dst) and '(' in dst:
                return True
            if op in ('mov', 'movb', 'movw', 'movl', 'movzbl', 'movzwl', 'movsbl', 'movswl', 'lea', 'leal') and dst in subregs:
                return False  # overwritten without reading
            if mentions(dst):
                return True  # add/or/and/shl/etc. read-modify-write
        else:
            # Single operand like incl %ecx, negl %ecx, notl %ecx, setne %cl
            if op.startswith('set'):
                return False
            return True
    return False


# ---------------------------------------------------------------------------
# DWARF parser (formal params, return types, AND i386 struct alignment!)
# ---------------------------------------------------------------------------

@dataclass
class DwarfSubprog:
    low_pc: int
    name: str
    decl_file: str
    decl_line: int
    ret_type_is_agg: bool = False
    ret_type_size: int = 0
    ret_type_name: str = ''
    param_sizes: list = field(default_factory=list)  # list of (name, raw_size, slot_size, is_fp)
    is_variadic: bool = False
    has_params_info: bool = False


@dataclass
class StructAlignFinding:
    name: str
    decl_file: str
    decl_line: int
    byte_size: int
    explicit_pack: str  # '' if not packed, else e.g. '#pragma pack(1)' or '__attribute__((packed))'
    issues: list  # list of strings describing misaligned 64-bit members / trailing pad
    abi_reachable: bool = False
    tag: str = 'struct'


def parse_debug_line_tables(binary: str):
    """Stream readelf --debug-dump=rawline to build {stmt_list_offset: {file_idx: path}}."""
    env = dict(os.environ, LC_ALL='C')
    tables = {}
    cur_off = None
    mode = None  # 'dir' or 'file'
    dirs = {}
    files = {}
    off_re = re.compile(r'^\s*Offset:\s*(0x[0-9a-fA-F]+|\d+)')
    dir_re = re.compile(r'^\s*(\d+)\s+(?:\([^)]*\):\s*)?(.*)$')
    file_v5_re = re.compile(r'^\s*(\d+)\s+(\d+)\s+(?:\([^)]*\):\s*)?(.*)$')
    file_v4_re = re.compile(r'^\s*(\d+)\s+(\d+)\s+\d+\s+\d+\s+(.*)$')
    with subprocess.Popen(['readelf', '--debug-dump=rawline', binary],
                          stdout=subprocess.PIPE, encoding='utf-8', errors='replace', bufsize=1 << 20, env=env) as p:
        for line in p.stdout:
            if line.startswith('  Offset:'):
                if cur_off is not None:
                    tables[cur_off] = files
                m = off_re.match(line)
                cur_off = int(m.group(1), 0) if m else None
                dirs, files, mode = {}, {}, None
            elif 'The Directory Table' in line:
                mode = 'dir'
            elif 'The File Name Table' in line:
                mode = 'file'
            elif line.startswith(' Line Number Statements:'):
                mode = None
            elif mode == 'dir':
                m = dir_re.match(line)
                if m:
                    dirs[int(m.group(1))] = m.group(2).strip()
            elif mode == 'file':
                m = file_v4_re.match(line)
                if m:
                    idx, d_idx, fname = int(m.group(1)), int(m.group(2)), m.group(3).strip()
                else:
                    m = file_v5_re.match(line)
                    if not m:
                        continue
                    idx, d_idx, fname = int(m.group(1)), int(m.group(2)), m.group(3).strip()
                d = dirs.get(d_idx, '')
                if d and not os.path.isabs(fname):
                    full = os.path.join(d, fname)
                else:
                    full = fname
                files[idx] = full
    if cur_off is not None:
        tables[cur_off] = files
    return tables


DIE_RE = re.compile(r'^\s*<(\d+)><([0-9a-f]+)>:.*?\((DW_TAG_\w+)\)')
ATTR_RE = re.compile(r'^\s*<[0-9a-f]+>\s+(DW_AT_\w+)\s*:\s*(.*)$')
REF_RE = re.compile(r'<0x([0-9a-f]+)>')
CU_RE = re.compile(r'^\s*Compilation Unit @ offset (0x[0-9a-f]+|[0-9a-f]+):')


def _strip_dwarf_str(val: str):
    # "(indirect string, offset: 0x123): foo" -> "foo"
    if '): ' in val:
        return val.rsplit('): ', 1)[1].strip()
    return val.strip()


def _parse_int(val: str):
    val = val.strip().split()[0]
    try:
        return int(val, 0)
    except ValueError:
        try:
            return int(val, 16)
        except ValueError:
            return None


_C_COMMENT_OR_STR_RE = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
    re.DOTALL,
)


def _strip_c_comments(text: str) -> str:
    """Strip C/C++ comments while preserving string/char literals and line numbers."""
    def _repl(m):
        s = m.group(0)
        if s[0] != '/':
            return s
        if s[1] == '/' or '\n' not in s:
            return ' ' * len(s)
        return '\n'.join(' ' * len(p) for p in s.split('\n'))
    return _C_COMMENT_OR_STR_RE.sub(_repl, text)


def _detect_source_pack_map(src_dir: str, inc_dir: str):
    """Build {rel_path: [(line_no, pack_state), ...]} for #pragma pack and __attribute__((packed))."""
    pack_by_file = {}
    all_files = (
        glob.glob(os.path.join(src_dir, '**', '*.cpp'), recursive=True)
        + glob.glob(os.path.join(src_dir, '**', '*.h'), recursive=True)
        + glob.glob(os.path.join(src_dir, '**', '*.c'), recursive=True)
        + glob.glob(os.path.join(inc_dir, '**', '*.h'), recursive=True)
    )
    root = os.path.abspath(os.path.join(src_dir, '..'))
    pragma_re = re.compile(r'^\s*#\s*pragma\s+pack\s*\(([^)]*)\)')
    for path in all_files:
        rel = os.path.relpath(os.path.abspath(path), root)
        raw = open(path, encoding='utf-8', errors='replace').read()
        lines = _strip_c_comments(raw).splitlines()
        stack = []
        cur = None
        state_per_line = {}
        for lineno, line in enumerate(lines, 1):
            m = pragma_re.search(line)
            if m:
                args = [a.strip() for a in m.group(1).split(',') if a.strip()]
                if not args:
                    cur = None
                elif args[0] == 'push':
                    stack.append(cur)
                    if len(args) >= 2:
                        try:
                            cur = int(args[1])
                        except ValueError:
                            pass
                elif args[0] == 'pop':
                    cur = stack.pop() if stack else None
                else:
                    try:
                        cur = int(args[0])
                    except ValueError:
                        pass
            if cur is not None and cur < 8:
                state_per_line[lineno] = f'#pragma pack({cur})'
            elif '__attribute__' in line and 'packed' in line:
                state_per_line[lineno] = '__attribute__((packed))'
        pack_by_file[rel] = (state_per_line, lines)
    return pack_by_file


def parse_dwarf(binary: str, target_addrs: set, src_dir: str, inc_dir: str, check_structs: bool = True):
    """Single streaming pass over readelf --debug-dump=info for subprogram params & struct alignment."""
    root = os.path.abspath(os.path.join(src_dir, '..'))
    file_tables = parse_debug_line_tables(binary) if check_structs else {}
    pack_map = _detect_source_pack_map(src_dir, inc_dir) if check_structs else {}

    subprogs = {}  # low_pc -> DwarfSubprog
    struct_findings = {}  # (rel_file, decl_line, name) -> StructAlignFinding
    structs_inspected_keys = set()
    total_cus = 0
    g1_cus = 0

    # Per-CU state
    cu_dies = {}  # die_off (int) -> dict
    cu_children = defaultdict(list)  # parent_off -> [child_off, ...]
    cu_stmt_list = None
    cu_name = ''
    cu_producer = ''
    stack = []  # [(depth, die_off)]

    def rel_path(p: str):
        if not p:
            return ''
        if os.path.isabs(p):
            try:
                r = os.path.relpath(p, root)
                return r
            except ValueError:
                return p
        # Normalize "./src/..." or "src/..."
        p = os.path.normpath(p)
        return p

    def flush_cu():
        nonlocal total_cus, g1_cus
        if not cu_dies:
            return
        total_cus += 1
        if cu_producer and re.search(r'(?:^|\s)-g1(?:\s|$)', cu_producer):
            g1_cus += 1
        ftab = file_tables.get(cu_stmt_list, {}) if cu_stmt_list is not None else {}

        # Memoized type resolution within this CU
        type_cache = {}

        def resolve_type(tid, depth=0):
            """Return (size_bytes, is_agg, is_fp, needs_win_align8, type_name)."""
            if tid is None or depth > 20:
                return (0, False, False, False, 'void')
            if tid in type_cache:
                return type_cache[tid]
            d = cu_dies.get(tid)
            if not d:
                return (0, False, False, False, '?')
            tag = d['tag']
            if tag in ('DW_TAG_typedef', 'DW_TAG_const_type', 'DW_TAG_volatile_type',
                       'DW_TAG_restrict_type', 'DW_TAG_atomic_type'):
                res = resolve_type(d.get('type'), depth + 1)
                if d.get('name') and tag == 'DW_TAG_typedef':
                    res = (res[0], res[1], res[2], res[3], d['name'])
                type_cache[tid] = res
                return res
            if tag in ('DW_TAG_pointer_type', 'DW_TAG_reference_type', 'DW_TAG_rvalue_reference_type'):
                sz = d.get('byte_size', 4)
                res = (sz, False, False, False, '*')
                type_cache[tid] = res
                return res
            if tag == 'DW_TAG_enumeration_type':
                sz = d.get('byte_size', 4)
                res = (sz, False, False, sz >= 8, d.get('name', 'enum'))
                type_cache[tid] = res
                return res
            if tag == 'DW_TAG_base_type':
                sz = d.get('byte_size', 0)
                enc = d.get('encoding', 0)
                is_fp = enc == 4  # DW_ATE_float
                # On Windows i386: 8-byte int/uint and double require 8-byte alignment.
                # (12-byte long double / 16-byte __float128 aren't Win32 ABI scalars)
                win8 = (sz == 8)
                res = (sz, False, is_fp, win8, d.get('name', 'base'))
                type_cache[tid] = res
                return res
            if tag == 'DW_TAG_array_type':
                elem = resolve_type(d.get('type'), depth + 1)
                cnt = 1
                for ch_id in cu_children.get(tid, ()):
                    ch = cu_dies.get(ch_id)
                    if ch and ch['tag'] == 'DW_TAG_subrange_type':
                        if 'count' in ch:
                            cnt *= ch['count']
                        elif 'upper_bound' in ch:
                            cnt *= (ch['upper_bound'] + 1)
                res = (elem[0] * cnt, True, False, elem[3], f'{elem[4]}[{cnt}]')
                type_cache[tid] = res
                return res
            if tag in ('DW_TAG_structure_type', 'DW_TAG_union_type', 'DW_TAG_class_type'):
                sz = d.get('byte_size', 0)
                # Guard against recursive type refs
                type_cache[tid] = (sz, True, False, False, d.get('name', 'struct'))
                # Check if any member or inherited base needs 8-byte alignment on Windows i386
                win8 = False
                for ch_id in cu_children.get(tid, ()):
                    ch = cu_dies.get(ch_id)
                    if not ch:
                        continue
                    if (ch['tag'] == 'DW_TAG_member' and (tag == 'DW_TAG_union_type' or 'loc' in ch)) \
                            or ch['tag'] == 'DW_TAG_inheritance':
                        mt = resolve_type(ch.get('type'), depth + 1)
                        if mt[3]:
                            win8 = True
                            break
                res = (sz, True, False, win8, d.get('name', 'struct'))
                type_cache[tid] = res
                return res
            res = (d.get('byte_size', 0), False, False, False, d.get('name', tag))
            type_cache[tid] = res
            return res

        # 1. Inspect subprograms whose low_pc is in target_addrs
        for die_id, d in cu_dies.items():
            if d['tag'] != 'DW_TAG_subprogram':
                continue
            low_pc = d.get('low_pc')
            if low_pc is None or low_pc not in target_addrs:
                continue
            # Follow abstract_origin / specification if present
            orig = d
            seen_ids = {die_id}
            while ('abstract_origin' in orig or 'specification' in orig):
                ref = orig.get('abstract_origin') or orig.get('specification')
                if ref in seen_ids or ref not in cu_dies:
                    break
                seen_ids.add(ref)
                orig = cu_dies[ref]
            name = d.get('name') or orig.get('name') or ''
            ret_tid = d.get('type') if 'type' in d else orig.get('type')
            rsz, ragg, _, _, rname = resolve_type(ret_tid)
            df_idx = d.get('decl_file') or orig.get('decl_file')
            dfile = rel_path(ftab.get(df_idx, cu_name)) if df_idx is not None else rel_path(cu_name)
            dline = d.get('decl_line') or orig.get('decl_line') or 0

            # Collect formal parameters from concrete die first, else from origin
            def collect_params(parent_id):
                ps = []
                variadic = False
                for cid in cu_children.get(parent_id, ()):
                    cd = cu_dies.get(cid)
                    if not cd:
                        continue
                    if cd['tag'] == 'DW_TAG_formal_parameter':
                        # Skip artificial 'this' if not real, though exports are free functions
                        if cd.get('artificial'):
                            continue
                        ptid = cd.get('type')
                        if ptid is None and 'abstract_origin' in cd:
                            ao = cu_dies.get(cd['abstract_origin'])
                            if ao:
                                ptid = ao.get('type')
                        psz, _, pfp, _, pname = resolve_type(ptid)
                        slot = ((psz + 3) // 4) * 4 if psz > 0 else 4
                        ps.append((cd.get('name', ''), psz, slot, pfp, pname))
                    elif cd['tag'] == 'DW_TAG_unspecified_parameters':
                        variadic = True
                return ps, variadic

            params, is_var = collect_params(die_id)
            if not params and not is_var and orig is not d:
                orig_id = d.get('abstract_origin') or d.get('specification')
                params, is_var = collect_params(orig_id)

            sp = DwarfSubprog(
                low_pc=low_pc,
                name=name,
                decl_file=dfile,
                decl_line=dline,
                ret_type_is_agg=ragg,
                ret_type_size=rsz,
                ret_type_name=rname,
                param_sizes=params,
                is_variadic=is_var,
                has_params_info=True,
            )
            # Prefer an entry that actually has parameters or declaration info
            prev = subprogs.get(low_pc)
            if prev is None or (len(sp.param_sizes) >= len(prev.param_sizes)):
                subprogs[low_pc] = sp

        # 2. Inspect non-packed structs/unions in src/ and include/ for 64-bit i386 alignment gaps
        if check_structs:
            # Build guest-API & pure-virtual COM/WinRT interface type reachability set
            reach_queue = []
            for die_id, d in cu_dies.items():
                if d['tag'] == 'DW_TAG_subprogram':
                    low_pc = d.get('low_pc')
                    if low_pc is not None and low_pc in target_addrs:
                        orig = d
                        seen_o = {die_id}
                        while 'abstract_origin' in orig or 'specification' in orig:
                            ref = orig.get('abstract_origin') or orig.get('specification')
                            if ref in seen_o or ref not in cu_dies:
                                break
                            seen_o.add(ref)
                            orig = cu_dies[ref]
                        for r_id in (die_id, orig['off']):
                            rd = cu_dies[r_id]
                            if 'type' in rd:
                                reach_queue.append(rd['type'])
                            for cid in cu_children.get(r_id, ()):
                                cd = cu_dies.get(cid)
                                if cd and cd['tag'] == 'DW_TAG_formal_parameter' and not cd.get('artificial'):
                                    ptid = cd.get('type')
                                    if ptid is None and 'abstract_origin' in cd:
                                        ao = cu_dies.get(cd['abstract_origin'])
                                        if ao:
                                            ptid = ao.get('type')
                                    if ptid is not None:
                                        reach_queue.append(ptid)
                elif d['tag'] in ('DW_TAG_structure_type', 'DW_TAG_class_type') and not d.get('declaration'):
                    df_idx = d.get('decl_file')
                    if df_idx is None:
                        continue
                    dfile = rel_path(ftab.get(df_idx, ''))
                    if not (dfile.startswith('src/') or dfile.startswith('include/')):
                        continue
                    has_real_member = False
                    virt_methods = []
                    for cid in cu_children.get(die_id, ()):
                        cd = cu_dies.get(cid)
                        if not cd:
                            continue
                        if cd['tag'] == 'DW_TAG_member' and 'loc' in cd and not cd.get('artificial'):
                            has_real_member = True
                            break
                        if cd['tag'] == 'DW_TAG_subprogram' and cd.get('virtuality', 0) > 0 and not cd.get('artificial'):
                            virt_methods.append(cid)
                    if not has_real_member and virt_methods:
                        for mid in virt_methods:
                            md = cu_dies[mid]
                            if 'type' in md:
                                reach_queue.append(md['type'])
                            for pcid in cu_children.get(mid, ()):
                                pcd = cu_dies.get(pcid)
                                if pcd and pcd['tag'] == 'DW_TAG_formal_parameter' and not pcd.get('artificial'):
                                    if 'type' in pcd:
                                        reach_queue.append(pcd['type'])

            name_to_def_dies = defaultdict(list)
            for die_id, d in cu_dies.items():
                if d['tag'] in ('DW_TAG_structure_type', 'DW_TAG_union_type', 'DW_TAG_class_type') \
                        and not d.get('declaration') and 'byte_size' in d and d.get('name'):
                    name_to_def_dies[d['name']].append(die_id)

            abi_reachable_dies = set()
            while reach_queue:
                tid = reach_queue.pop()
                if tid is None or tid in abi_reachable_dies:
                    continue
                td = cu_dies.get(tid)
                if not td:
                    continue
                abi_reachable_dies.add(tid)
                ttag = td['tag']
                if ttag in ('DW_TAG_pointer_type', 'DW_TAG_reference_type', 'DW_TAG_rvalue_reference_type',
                            'DW_TAG_typedef', 'DW_TAG_const_type', 'DW_TAG_volatile_type',
                            'DW_TAG_restrict_type', 'DW_TAG_atomic_type', 'DW_TAG_array_type'):
                    if 'type' in td:
                        reach_queue.append(td['type'])
                elif ttag == 'DW_TAG_subroutine_type':
                    if 'type' in td:
                        reach_queue.append(td['type'])
                    for cid in cu_children.get(tid, ()):
                        cd = cu_dies.get(cid)
                        if cd and cd['tag'] == 'DW_TAG_formal_parameter' and 'type' in cd:
                            reach_queue.append(cd['type'])
                elif ttag in ('DW_TAG_structure_type', 'DW_TAG_union_type', 'DW_TAG_class_type'):
                    if td.get('declaration') and td.get('name'):
                        reach_queue.extend(name_to_def_dies.get(td['name'], ()))
                    else:
                        for cid in cu_children.get(tid, ()):
                            cd = cu_dies.get(cid)
                            if not cd:
                                continue
                            if (cd['tag'] == 'DW_TAG_member' and (ttag == 'DW_TAG_union_type' or 'loc' in cd) and not cd.get('artificial')) \
                                    or cd['tag'] == 'DW_TAG_inheritance':
                                if 'type' in cd:
                                    reach_queue.append(cd['type'])

            # Map struct/union DIE -> typedef name for `typedef struct/union { ... } Foo;`
            typedef_names = {}
            for die_id, d in cu_dies.items():
                if d['tag'] == 'DW_TAG_typedef' and 'type' in d and d.get('name'):
                    typedef_names.setdefault(d['type'], d['name'])

            for die_id, d in cu_dies.items():
                if d['tag'] not in ('DW_TAG_structure_type', 'DW_TAG_union_type', 'DW_TAG_class_type'):
                    continue
                if d.get('declaration') or 'byte_size' not in d:
                    continue
                df_idx = d.get('decl_file')
                if df_idx is None:
                    continue
                dfile = rel_path(ftab.get(df_idx, ''))
                if not (dfile.startswith('src/') or dfile.startswith('include/')):
                    continue
                if dfile.endswith('.inc') or 'authroot_' in dfile:
                    continue
                sname = d.get('name') or typedef_names.get(die_id) or d.get('linkage_name') or ''
                if not sname:
                    sname = f'<anon@{d.get("decl_line", 0)}>'
                if 'lambda' in sname:
                    continue
                dline = d.get('decl_line', 0)
                is_union = (d['tag'] == 'DW_TAG_union_type')
                key = (dfile, dline, sname)
                structs_inspected_keys.add(key)
                is_reachable = (die_id in abi_reachable_dies)
                if key in struct_findings:
                    if is_reachable:
                        struct_findings[key].abi_reachable = True
                    continue

                sz = d['byte_size']
                members = []
                bases = []
                for cid in cu_children.get(die_id, ()):
                    cd = cu_dies.get(cid)
                    if not cd:
                        continue
                    if cd['tag'] == 'DW_TAG_member' and (is_union or 'loc' in cd):
                        members.append(cd)
                    elif cd['tag'] == 'DW_TAG_inheritance':
                        bases.append(cd)
                if not members and not bases:
                    continue

                # Check if explicitly packed in source (pragma pack or __attribute__((packed)))
                pack_state = ''
                if dfile in pack_map:
                    pm, lines = pack_map[dfile]
                    pack_state = pm.get(dline, '')
                    if not pack_state and dline > 0:
                        # Follow brace depth to the struct's closing '}' (handling nested structs/unions & >40-line structs)
                        bdepth = 0
                        saw_open = False
                        for ln in range(dline, len(lines) + 1):
                            lt = lines[ln - 1]
                            if not saw_open:
                                if '__attribute__' in lt and 'packed' in lt:
                                    pack_state = '__attribute__((packed))'
                                    break
                                if '{' in lt:
                                    saw_open = True
                                elif ';' in lt:
                                    break
                            if saw_open:
                                bdepth += lt.count('{') - lt.count('}')
                                if bdepth <= 0:
                                    tail_end = min(len(lines), ln + 2)
                                    for tln in range(ln, tail_end + 1):
                                        tl = lines[tln - 1]
                                        if '__attribute__' in tl and 'packed' in tl:
                                            pack_state = '__attribute__((packed))'
                                            break
                                        if ';' in tl:
                                            break
                                    break

                # Also detect implicit packing (e.g. a 4-byte field at non-4-byte offset or 2-byte field at odd offset)
                is_tightly_packed = bool(pack_state)
                if not is_tightly_packed and not is_union:
                    for m in members:
                        msz, magg, _, _, _ = resolve_type(m.get('type'))
                        loc = m['loc']
                        if not magg and msz in (2, 4) and (loc % msz) != 0:
                            is_tightly_packed = True
                            pack_state = 'inferred-packed'
                            break

                if is_tightly_packed:
                    continue

                issues = []
                has_win8_member = False
                for b in bases:
                    bsz, _, _, bwin8, btype = resolve_type(b.get('type'))
                    if not bwin8:
                        continue
                    has_win8_member = True
                    bloc = b.get('loc', 0)
                    if bloc % 8 != 0:
                        issues.append(f"base '{btype}' (size={bsz}) at offset {bloc} (mod 8 = {bloc % 8})")
                for m in members:
                    msz, magg, mfp, mwin8, mtype = resolve_type(m.get('type'))
                    if not mwin8:
                        continue
                    has_win8_member = True
                    loc = 0 if is_union else m['loc']
                    if loc % 8 != 0:
                        issues.append(f"member '{m.get('name', '?')}' ({mtype}, size={msz}) at offset {loc} (mod 8 = {loc % 8})")
                if has_win8_member and (sz % 8 != 0):
                    issues.append(f"sizeof={sz} (mod 8 = {sz % 8}, missing 4-byte trailing pad for 8-byte Windows i386 alignment)")

                if issues:
                    struct_findings[key] = StructAlignFinding(
                        name=sname, decl_file=dfile, decl_line=dline,
                        byte_size=sz, explicit_pack=pack_state, issues=issues,
                        abi_reachable=is_reachable,
                        tag=('union' if is_union else 'struct'),
                    )

    env = dict(os.environ, LC_ALL='C')
    with subprocess.Popen(['readelf', '--debug-dump=info', binary],
                          stdout=subprocess.PIPE, encoding='utf-8', errors='replace', bufsize=1 << 20, env=env) as p:
        cur_die = None
        for line in p.stdout:
            if line.startswith('  Compilation Unit @'):
                flush_cu()
                cu_dies.clear()
                cu_children.clear()
                cu_stmt_list = None
                cu_name = ''
                cu_producer = ''
                stack.clear()
                cur_die = None
                continue
            m = DIE_RE.match(line)
            if m:
                depth = int(m.group(1))
                off = int(m.group(2), 16)
                tag = m.group(3)
                d = {'tag': tag, 'off': off}
                cu_dies[off] = d
                while stack and stack[-1][0] >= depth:
                    stack.pop()
                if stack:
                    cu_children[stack[-1][1]].append(off)
                stack.append((depth, off))
                cur_die = d
                continue
            if cur_die is None:
                continue
            m = ATTR_RE.match(line)
            if not m:
                continue
            attr, val = m.group(1), m.group(2)
            tag = cur_die['tag']
            if tag == 'DW_TAG_compile_unit':
                if attr == 'DW_AT_name':
                    cu_name = _strip_dwarf_str(val)
                elif attr == 'DW_AT_stmt_list':
                    cu_stmt_list = _parse_int(val)
                elif attr == 'DW_AT_producer':
                    cu_producer = _strip_dwarf_str(val)
                continue
            if attr == 'DW_AT_name':
                cur_die['name'] = _strip_dwarf_str(val)
            elif attr == 'DW_AT_linkage_name':
                cur_die['linkage_name'] = _strip_dwarf_str(val)
            elif attr == 'DW_AT_low_pc':
                v = _parse_int(val)
                if v is not None:
                    cur_die['low_pc'] = v
            elif attr == 'DW_AT_byte_size':
                v = _parse_int(val)
                if v is not None:
                    cur_die['byte_size'] = v
            elif attr == 'DW_AT_encoding':
                v = _parse_int(val)
                if v is not None:
                    cur_die['encoding'] = v
            elif attr == 'DW_AT_type':
                rm = REF_RE.search(val)
                if rm:
                    cur_die['type'] = int(rm.group(1), 16)
            elif attr == 'DW_AT_abstract_origin':
                rm = REF_RE.search(val)
                if rm:
                    cur_die['abstract_origin'] = int(rm.group(1), 16)
            elif attr == 'DW_AT_specification':
                rm = REF_RE.search(val)
                if rm:
                    cur_die['specification'] = int(rm.group(1), 16)
            elif attr == 'DW_AT_data_member_location':
                v = _parse_int(val)
                if v is not None:
                    cur_die['loc'] = v
            elif attr == 'DW_AT_decl_file':
                v = _parse_int(val)
                if v is not None:
                    cur_die['decl_file'] = v
            elif attr == 'DW_AT_decl_line':
                v = _parse_int(val)
                if v is not None:
                    cur_die['decl_line'] = v
            elif attr == 'DW_AT_declaration':
                cur_die['declaration'] = True
            elif attr == 'DW_AT_artificial':
                cur_die['artificial'] = True
            elif attr == 'DW_AT_virtuality':
                v = _parse_int(val)
                if v is not None:
                    cur_die['virtuality'] = v
            elif attr == 'DW_AT_upper_bound':
                v = _parse_int(val)
                if v is not None:
                    cur_die['upper_bound'] = v
            elif attr == 'DW_AT_count':
                v = _parse_int(val)
                if v is not None:
                    cur_die['count'] = v
    flush_cu()
    dwarf_stats = {
        'structs_inspected': len(structs_inspected_keys),
        'total_cus': total_cus,
        'g1_cus': g1_cus,
    }
    return subprogs, sorted(struct_findings.values(), key=lambda x: (x.decl_file, x.decl_line, x.name)), dwarf_stats


# ---------------------------------------------------------------------------
# Part B3 supplement: local shadows of titania.h's 8-byte-aligned Win64 types
# ---------------------------------------------------------------------------

_ALIGNED_WIN64_TYPES = {'LONGLONG', 'ULONGLONG', 'DWORD64', 'ULONG64', 'UINT64', 'INT64', 'DOUBLE'}
_ALIGNED_WIN64_ALT = '|'.join(sorted(_ALIGNED_WIN64_TYPES))
_USING_SHADOW_RE = re.compile(rf'\busing\s+({_ALIGNED_WIN64_ALT})\s*=\s*([^;]+);')
_TYPEDEF_STMT_RE = re.compile(r'\btypedef\s+([^;{}]+);')
_ATTR_ALIGN8_RE = re.compile(r'__attribute__\s*\(\([^)]*\baligned\s*\(\s*8\s*\)[^)]*\)\)')
_ATTR_ANY_RE = re.compile(r'__attribute__\s*\(\([^)]*\)\)')


def audit_typedef_shadows(src_dir: str, inc_dir: str):
    """Flag local typedef/using declarations redefining titania.h's 8B-aligned 64-bit types without aligned(8)."""
    root = os.path.abspath(os.path.join(src_dir, '..'))
    all_files = sorted(
        glob.glob(os.path.join(src_dir, '**', '*.cpp'), recursive=True)
        + glob.glob(os.path.join(src_dir, '**', '*.h'), recursive=True)
        + glob.glob(os.path.join(src_dir, '**', '*.c'), recursive=True)
        + glob.glob(os.path.join(inc_dir, '**', '*.h'), recursive=True)
    )
    findings = []
    for path in all_files:
        rel = os.path.relpath(os.path.abspath(path), root)
        if rel == 'include/titania.h' or rel.endswith('.inc') or 'authroot_' in rel:
            continue
        raw = open(path, encoding='utf-8', errors='replace').read()
        lines = _strip_c_comments(raw).splitlines()
        for lineno, line in enumerate(lines, 1):
            for m in _USING_SHADOW_RE.finditer(line):
                name, rhs = m.group(1), m.group(2).strip()
                rhs_clean = rhs.lstrip(':').strip()
                if rhs_clean not in _ALIGNED_WIN64_TYPES and not re.search(r'aligned\s*\(\s*8\s*\)', m.group(0)):
                    findings.append(f'{rel}:{lineno}: local `using {name} = {rhs};` shadows 8B-aligned titania.h type')
            for m in _TYPEDEF_STMT_RE.finditer(line):
                norm = _ATTR_ALIGN8_RE.sub(' __TT_ALIGN8__ ', m.group(1))
                norm = _ATTR_ANY_RE.sub(' ', norm)
                if '(' in norm or ')' in norm:
                    continue
                parts = [p.strip() for p in norm.split(',') if p.strip()]
                if not parts:
                    continue
                first_toks = parts[0].split()
                first_plain = [t for t in first_toks if t != '__TT_ALIGN8__']
                if len(first_plain) < 2:
                    continue
                base_toks = first_plain[:-1]
                if any(tok in base_toks for tok in ('struct', 'union', 'enum')):
                    continue
                base_str = ' '.join(base_toks)
                if base_str.lstrip(':').strip() in _ALIGNED_WIN64_TYPES:
                    continue
                first_decl = first_plain[-1]
                # Check if aligned(8) applies to the base specifier before the first declarator
                first_decl_idx = len(first_toks) - 1 - first_toks[::-1].index(first_decl)
                base_aligned = '__TT_ALIGN8__' in first_toks[:first_decl_idx]
                decls = [(first_decl, base_aligned or ('__TT_ALIGN8__' in first_toks[first_decl_idx + 1:]))]
                for part in parts[1:]:
                    ptoks = part.split()
                    pplain = [t for t in ptoks if t != '__TT_ALIGN8__']
                    if pplain:
                        decls.append((pplain[0], base_aligned or ('__TT_ALIGN8__' in ptoks)))
                for decl, is_aligned in decls:
                    if decl.startswith('*') or decl.endswith(']'):
                        continue
                    if decl in _ALIGNED_WIN64_TYPES and not is_aligned:
                        findings.append(f'{rel}:{lineno}: local `typedef {base_str} {decl};` shadows 8B-aligned titania.h type')
    return findings


# ---------------------------------------------------------------------------
# Wine upstream .spec parser
# ---------------------------------------------------------------------------

ARG_SIZES_I386 = {
    'word': 4, 's_word': 4, 'segptr': 4, 'segstr': 4,
    'long': 4, 'ptr': 4, 'str': 4, 'wstr': 4, 'float': 4,
    'int64': 8, 'double': 8,
    'int128': 16,
}
FASTCALL_REG_ARGS = {'long', 'ptr', 'str', 'wstr'}

SPEC_LINE_RE = re.compile(
    r'^\s*(\d+|@)\s+'
    r'(stdcall|cdecl|varargs|thiscall|stub|extern|variable|equate|pascal)\s+'
    r'((?:-\S+\s+)*)'
    r'([^\s(]+)'
    r'(?:\s*\(([^)]*)\))?'
    r'(?:\s+(\S+))?'
)


@dataclass
class SpecEntry:
    dll: str
    ordinal: str
    kind: str  # stdcall, cdecl, varargs, thiscall, stub, extern, ...
    flags: list
    name: str
    args: list
    target: str
    expected_pop: int  # None for stub/extern
    total_arg_bytes: int  # sum of all arg sizes on i386
    spec_file: str
    spec_line: int

    @property
    def is_fastcall(self):
        return '-fastcall' in self.flags

    @property
    def is_thiscall(self):
        return self.kind == 'thiscall' or '-thiscall' in self.flags

    @property
    def is_ret64(self):
        return '-ret64' in self.flags


def _arch_matches_i386(flags):
    pos = set()
    neg = set()
    for fl in flags:
        if fl == '-i386':
            pos.add('i386')
        elif fl.startswith('-arch='):
            for tok in fl[6:].split(','):
                if tok.startswith('!'):
                    neg.add(tok[1:])
                else:
                    pos.add(tok)
    if 'i386' in neg or 'win32' in neg:
        return False
    if pos:
        return ('i386' in pos) or ('win32' in pos)
    return True


def _compute_spec_pop(kind, flags, args):
    if kind in ('stub', 'extern', 'variable', 'equate', 'pascal'):
        return None, 0
    total = 0
    for a in args:
        if a not in ARG_SIZES_I386:
            return None, 0
        total += ARG_SIZES_I386[a]
    if kind in ('cdecl', 'varargs'):
        return 0, total
    # stdcall / thiscall
    if kind == 'thiscall' or '-thiscall' in flags:
        return max(0, total - 4), total
    if '-fastcall' in flags:
        # MSVC __fastcall: first up to 2 <=4-byte non-float integer/ptr args go in ecx, edx
        regs = 0
        stack = 0
        for a in args:
            if a in FASTCALL_REG_ARGS and regs < 2:
                regs += 1
            else:
                stack += ARG_SIZES_I386[a]
        return stack, total
    return total, total


def parse_wine_specs(wine_dlls_dir: str):
    """Parse all Win32 Wine .spec files under wine_dlls_dir.

    Returns:
      by_dll: {dll_name: {export_name: SpecEntry, '#<ord>': SpecEntry}}
      by_name: {export_name: [SpecEntry, ...]}
    """
    by_dll = defaultdict(dict)
    by_name = defaultdict(list)
    spec_paths = sorted(glob.glob(os.path.join(wine_dlls_dir, '*', '*.spec')))
    for spath in spec_paths:
        base = os.path.basename(spath)[:-5].lower()
        # Skip 16-bit specs
        if re.search(r'(?:16|\.vxd|\.mod)$', base):
            continue
        dll = re.sub(r'\.dll$', '', base)
        try:
            lines = open(spath, encoding='utf-8', errors='replace').readlines()
        except OSError:
            continue
        for lineno, raw in enumerate(lines, 1):
            line = raw.split('#', 1)[0].split(';', 1)[0].strip()
            if not line:
                continue
            m = SPEC_LINE_RE.match(line)
            if not m:
                continue
            ordinal, kind, flags_s, ename, args_s, target = m.groups()
            if kind == 'pascal':
                continue
            flags = flags_s.split() if flags_s else []
            if not _arch_matches_i386(flags):
                continue
            args = [a for a in (args_s or '').split() if a]
            exp_pop, total_bytes = _compute_spec_pop(kind, flags, args)
            entry = SpecEntry(
                dll=dll, ordinal=ordinal, kind=kind, flags=flags,
                name=ename, args=args, target=target or '',
                expected_pop=exp_pop, total_arg_bytes=total_bytes,
                spec_file=os.path.relpath(spath, wine_dlls_dir), spec_line=lineno,
            )
            # Prefer non-stub over stub if duplicated in same spec
            prev = by_dll[dll].get(ename)
            if prev is None or (prev.kind == 'stub' and entry.kind != 'stub'):
                by_dll[dll][ename] = entry
            if ordinal != '@':
                ord_key = f'#{ordinal}'
                prev_o = by_dll[dll].get(ord_key)
                if prev_o is None or (prev_o.kind == 'stub' and entry.kind != 'stub'):
                    by_dll[dll][ord_key] = entry
            if ename != '@' and '-noname' not in flags:
                by_name[ename].append(entry)
    return by_dll, by_name


# DLL aliases between Titania TT_EXPORTS dll names and Wine .spec names
DLL_ALIASES = {
    'winspool': ['winspool.drv'],
    'winspool.drv': ['winspool.drv'],
    'kernel32': ['kernel32', 'kernelbase'],
    'kernelbase': ['kernelbase', 'kernel32'],
    'advapi32': ['advapi32', 'sechost', 'cryptsp', 'cryptbase', 'kernelbase'],
    'cryptsp': ['cryptsp', 'advapi32'],
    'cryptbase': ['cryptbase', 'advapi32'],
    'security': ['security', 'secur32', 'sspicli'],
    'secur32': ['secur32', 'sspicli'],
    'sspicli': ['sspicli', 'secur32'],
    'ucrtbase': ['ucrtbase', 'msvcrt'],
    'msvcrt': ['msvcrt', 'ucrtbase', 'vcruntime140'],
    'combase': ['combase', 'ole32'],
    'ole32': ['ole32', 'combase'],
    'shfolder': ['shfolder', 'shell32'],
    'wsock32': ['wsock32', 'ws2_32'],
    'ws2_32': ['ws2_32', 'wsock32'],
    'imagehlp': ['imagehlp', 'dbghelp'],
    'dbghelp': ['dbghelp', 'imagehlp'],
    'msftedit': ['msftedit', 'riched20'],
    'riched32': ['riched32', 'riched20'],
    'd3dcompiler': ['d3dcompiler_47', 'd3dcompiler_46'],
    'xaudio2_9': ['xaudio2_9', 'xaudio2_8'],
    'xaudio2_9redist': ['xaudio2_9', 'xaudio2_8'],
    'xaudio2_8': ['xaudio2_8', 'xaudio2_9'],
    'xinput1_4': ['xinput1_4', 'xinput1_3', 'xinput9_1_0'],
    'xinput1_3': ['xinput1_3', 'xinput1_4', 'xinput9_1_0'],
    'xinput9_1_0': ['xinput9_1_0', 'xinput1_3', 'xinput1_4'],
    'win32u': ['win32u', 'user32', 'gdi32'],
    'user32': ['user32', 'win32u'],
    'gdi32': ['gdi32', 'win32u'],
    'synchronization': ['api-ms-win-core-synch-l1-2-0', 'kernelbase', 'kernel32'],
    'icu': ['icu', 'icuuc', 'icuin'],
    'ddraw_': ['ddraw'],
}


def _resolve_spec_forwarder(entry: SpecEntry, by_dll: dict, depth: int = 0):
    """If a Wine .spec forwarder/alias omitted its args (e.g. `stdcall Foo() gdi32.Foo` or intra-DLL alias), follow it."""
    if depth > 4 or not entry or not entry.target:
        return entry
    if entry.kind == 'stdcall' and not entry.args:
        if '.' in entry.target:
            tdll, tname = entry.target.rsplit('.', 1)
            tdll = re.sub(r'\.dll$', '', tdll.lower())
            tgt = by_dll.get(tdll, {}).get(tname)
            if tgt and tgt.kind != 'stub':
                return _resolve_spec_forwarder(tgt, by_dll, depth + 1)
            # Forwarder with empty () pointing to an unimplemented/stub target in Wine has unknown arity
            return SpecEntry(
                dll=entry.dll, ordinal=entry.ordinal, kind='stub', flags=entry.flags,
                name=entry.name, args=entry.args, target=entry.target,
                expected_pop=None, total_arg_bytes=0,
                spec_file=entry.spec_file, spec_line=entry.spec_line,
            )
        # Intra-DLL alias (e.g. `ZwFoo() NtFoo` in ntdll.spec): resolve only when target is another export in the same DLL
        tgt = by_dll.get(entry.dll, {}).get(entry.target)
        if tgt and tgt is not entry:
            if tgt.kind != 'stub':
                return _resolve_spec_forwarder(tgt, by_dll, depth + 1)
            return SpecEntry(
                dll=entry.dll, ordinal=entry.ordinal, kind='stub', flags=entry.flags,
                name=entry.name, args=entry.args, target=entry.target,
                expected_pop=None, total_arg_bytes=0,
                spec_file=entry.spec_file, spec_line=entry.spec_line,
            )
    return entry


def lookup_wine_spec(dll: str, ename: str, by_dll: dict, by_name: dict):
    """Find best matching Wine SpecEntry for (dll, ename). Returns (entry, match_kind)."""
    # 1. Exact DLL and direct aliases
    cands = [dll] + [d for d in DLL_ALIASES.get(dll, []) if d != dll]
    best_stub = None
    for d in cands:
        e = by_dll.get(d, {}).get(ename)
        if e:
            if e.kind != 'stub':
                return _resolve_spec_forwarder(e, by_dll), ('exact' if d == dll else f'alias:{d}')
            if best_stub is None:
                best_stub = (e, f'stub:{d}')

    # 2. If it's an ordinal export (#N), do not cross-DLL fallback (ordinals are DLL-specific!)
    if ename.startswith('#'):
        return best_stub if best_stub else (None, 'missing')

    # 3. Fallback across all Wine specs by exact export name ONLY if all non-stub specs agree
    all_e = [
        _resolve_spec_forwarder(e, by_dll)
        for e in by_name.get(ename, [])
        if e.kind not in ('stub', 'extern', 'variable', 'equate')
    ]
    all_e = [e for e in all_e if e and e.kind not in ('stub', 'extern', 'variable', 'equate')]
    if all_e:
        pops = {(e.kind, e.is_fastcall, e.is_thiscall, e.expected_pop, e.total_arg_bytes) for e in all_e}
        if len(pops) == 1:
            return all_e[0], f'global:{all_e[0].dll}'
        # Even if multiple disagree slightly, report ambiguity if pop differs
        pop_vals = {e.expected_pop for e in all_e}
        if len(pop_vals) == 1:
            return all_e[0], f'global-pop:{all_e[0].dll}'
        return None, 'ambiguous'

    return best_stub if best_stub else (None, 'missing')


# ---------------------------------------------------------------------------
# Part A: Arity & Calling-Convention Cross-Check
# ---------------------------------------------------------------------------

# Wine ntdll.spec marks these i386 MSVC 64-bit math helpers `cdecl -norelay` so winebuild
# omits @16 name decoration, while Wine's own large_int.c and Windows ABI implement them as
# stdcall (callee pops 16 bytes).
WINE_STDCALL16_HELPERS = {
    '_alldiv', '_alldvrm', '_allmul', '_allrem', '_aulldiv', '_aulldvrm', '_aullrem',
}


def audit_arity(exports, disasm, dwarf_subprogs, wine_by_dll, wine_by_name, binary=None, src_dir=None):
    stats = defaultdict(int)
    raw_findings = {
        'POP_MISMATCH': [],
        'CC_MISMATCH': [],
        'CDECL_ARITY_MISMATCH': [],
        'VARARGS_MISMATCH': [],
        'NORET_ARITY_MISMATCH': [],
        'SRET_ABI_HAZARD': [],
    }
    seen_sret = set()

    for exp in exports:
        stats['total'] += 1
        if exp.name.startswith('Titania'):
            stats['titania_internal'] += 1
            continue

        spec, mkind = lookup_wine_spec(exp.dll, exp.name, wine_by_dll, wine_by_name)
        pops = resolve_pops(exp.fn_va, disasm)
        dsub = dwarf_subprogs.get(exp.fn_va)
        dfunc = disasm.get(exp.fn_va)

        # Always check for i386 struct-return ABI hazard on every exported function!
        if dsub and dsub.ret_type_is_agg and dsub.ret_type_size > 0 and exp.fn_va not in seen_sret:
            seen_sret.add(exp.fn_va)
            # On i386 Linux GCC, returning ANY struct by value uses hidden sret pointer on stack!
            # MSVC returns <= 8-byte POD structs in EAX/EDX (no sret pointer), and for > 8-byte
            # cdecl structs caller pops sret pointer (GCC pops it with ret $4 unless
            # callee_pop_aggregate_return(0) is set).
            is_small = dsub.ret_type_size <= 8
            is_bad_large_cdecl = (dsub.ret_type_size > 8 and pops and pops != {0}
                                  and spec and spec.kind in ('cdecl', 'varargs'))
            if is_small or is_bad_large_cdecl:
                raw_findings['SRET_ABI_HAZARD'].append((
                    exp,
                    f'{exp.dll}!{exp.name}',
                    f'returns aggregate {dsub.ret_type_name} ({dsub.ret_type_size}B) by value on i386; '
                    f'compiled pops={sorted(pops)}'
                    + (f', wine={spec.kind}({",".join(spec.args)}) pop={spec.expected_pop}' if spec else ''),
                ))

        if spec is None:
            stats[f'wine_{mkind}'] += 1
            continue
        if spec.kind == 'stub':
            stats['wine_stub'] += 1
            continue
        if spec.kind in ('extern', 'variable', 'equate'):
            stats['wine_data'] += 1
            continue
        if spec.expected_pop is None:
            stats['wine_unknown_pop'] += 1
            continue

        stats['compared'] += 1
        if mkind == 'exact':
            stats['compared_exact'] += 1
        else:
            stats['compared_fallback'] += 1

        spec_desc = (
            f"{spec.kind}"
            f"{' -fastcall' if spec.is_fastcall else ''}"
            f"{' -thiscall' if spec.is_thiscall else ''}"
            f"({','.join(spec.args)}) -> pop={spec.expected_pop}, total={spec.total_arg_bytes}B "
            f"[{spec.spec_file}:{spec.spec_line}]"
        )

        # 1. Check compiled ret $N vs Wine expected_pop
        expected_pop = spec.expected_pop
        expected_total = spec.total_arg_bytes
        if exp.dll == 'ntdll' and exp.name in WINE_STDCALL16_HELPERS:
            expected_pop = 16
        # Real Windows 10 win32u!NtUserSetMenu takes 3 args (HWND, HMENU, BOOL redraw -> ret 12),
        # while Wine's win32u.spec lists 2 args (review 304 H1, tests/export_parity.c).
        if exp.dll == 'win32u' and exp.name == 'NtUserSetMenu':
            expected_pop = 12
            expected_total = 12
        # On Windows i386 stdcall returning a >8B struct by value, callee pops the hidden 4B sret ptr
        if spec.kind == 'stdcall' and not spec.is_fastcall and not spec.is_thiscall:
            if dsub and dsub.ret_type_is_agg and dsub.ret_type_size > 8:
                expected_pop = spec.expected_pop + 4

        if not pops:
            stats['titania_no_ret'] += 1
            if dfunc and dfunc.indirect_jmp:
                stats['naked_thunks'] += 1
                continue
            # For noreturn / asm stubs without ret, check DWARF parameter bytes!
            if dsub and dsub.has_params_info:
                dwarf_bytes = sum(p[2] for p in dsub.param_sizes)
                if spec.kind != 'varargs' and dwarf_bytes != expected_total:
                    raw_findings['NORET_ARITY_MISMATCH'].append((
                        exp,
                        f'{exp.dll}!{exp.name} ({mkind})',
                        f'no ret in disasm; DWARF params={dwarf_bytes}B ({len(dsub.param_sizes)} args) '
                        f'vs wine {spec_desc}',
                    ))
            continue

        if pops != {expected_pop}:
            d_info = ''
            if dsub and dsub.has_params_info:
                d_bytes = sum(p[2] for p in dsub.param_sizes)
                d_info = f'; DWARF={d_bytes}B ({len(dsub.param_sizes)} args, var={dsub.is_variadic})'
            raw_findings['POP_MISMATCH'].append((
                exp,
                f'{exp.dll}!{exp.name} ({mkind})',
                f'titania pops={sorted(pops)}{d_info} vs wine {spec_desc}',
            ))
            continue

        # 2. If pop matched, check fastcall / thiscall register usage when pop == 0 (or in general)
        if spec.is_fastcall or spec.is_thiscall:
            need_ecx = len(spec.args) >= 1 and (spec.is_thiscall or spec.args[0] in FASTCALL_REG_ARGS)
            need_edx = spec.is_fastcall and len(spec.args) >= 2 and spec.args[1] in FASTCALL_REG_ARGS
            r_ecx = disasm_reads_reg_before_write(dfunc, 'ecx') if need_ecx else True
            r_edx = disasm_reads_reg_before_write(dfunc, 'edx') if need_edx else True
            # Check source line too for fastcall/thiscall attribute if suspicious
            if (need_ecx and r_ecx is False) or (need_edx and r_edx is False):
                raw_findings['CC_MISMATCH'].append((
                    exp,
                    f'{exp.dll}!{exp.name} ({mkind})',
                    f'pop matches ({sorted(pops)}) but prologue does not appear to read '
                    f'{"%ecx" if (need_ecx and r_ecx is False) else ""}'
                    f'{"/" if (need_ecx and r_ecx is False and need_edx and r_edx is False) else ""}'
                    f'{"%edx" if (need_edx and r_edx is False) else ""} '
                    f'for wine {spec_desc}',
                ))

        # 3. For cdecl exports (pop == 0 on both sides), cross-check DWARF parameter bytes!
        if spec.kind == 'cdecl' and dsub and dsub.has_params_info:
            dwarf_bytes = sum(p[2] for p in dsub.param_sizes)
            if not dsub.is_variadic and dwarf_bytes != spec.total_arg_bytes:
                raw_findings['CDECL_ARITY_MISMATCH'].append((
                    exp,
                    f'{exp.dll}!{exp.name} ({mkind})',
                    f'DWARF params={dwarf_bytes}B ({len(dsub.param_sizes)} args) vs wine {spec_desc}',
                ))

        # 4. For varargs exports, verify DWARF variadic flag (or fixed-arg count <= wine fixed)
        if spec.kind == 'varargs' and dsub and dsub.has_params_info:
            dwarf_bytes = sum(p[2] for p in dsub.param_sizes)
            if not dsub.is_variadic and dwarf_bytes != spec.total_arg_bytes:
                raw_findings['VARARGS_MISMATCH'].append((
                    exp,
                    f'{exp.dll}!{exp.name} ({mkind})',
                    f'DWARF non-variadic params={dwarf_bytes}B ({len(dsub.param_sizes)} args) vs wine {spec_desc}',
                ))

    flagged = [exp for items in raw_findings.values() for exp, _, _ in items]
    resolve_export_details(binary, src_dir, flagged)
    findings = {
        cat: [f'{prefix} -> {exp.demangled} [{exp.src_loc}]: {detail}'
              for exp, prefix, detail in items]
        for cat, items in raw_findings.items()
    }
    return stats, findings


# ---------------------------------------------------------------------------
# Part B1: Assembly stack alignment & aligned SIMD / FPU audit
# ---------------------------------------------------------------------------

ALIGNED_SIMD_RE = re.compile(
    r'\b(movaps|movapd|movdqa|movntdq|movntps|movntpd|vmovaps|vmovapd|vmovdqa|'
    r'fxsave(?:64)?|fxrstor(?:64)?|xsave(?:64)?|xrstor(?:64)?)\b',
    re.IGNORECASE,
)
CALL_RE = re.compile(r'\b(callq?|calll)\s+([^\s;,\\"]+)', re.IGNORECASE)
STACK_ALIGN_RE = re.compile(
    r'\band[ql]?\s+\$(?:-16|-0x10|-32|-0x20|0xfffffff0|0xffffffe0|0xfffffffffffffff0|0xffffffffffffffe0)\s*,\s*%+[er]?sp\b',
    re.IGNORECASE,
)
PTR_ALIGN_GUARD_RE = re.compile(r'\btest[blqw]?\s+\$(?:15|0xf)\b|alignas\s*\(\s*16\s*\)', re.IGNORECASE)
LOCAL_PIC_CALL_RE = re.compile(r'^(\d+[fb]|__x86\.get_pc_thunk)', re.IGNORECASE)


def _load_windows_pops_tables(root: str):
    def rows(path):
        with open(os.path.join(root, path), encoding='utf-8') as f:
            return [l.rstrip('\n').split('\t') for l in f if l.strip() and l[0] != '#']

    windows = {(d, n): int(b) for d, n, b, _ in rows('tests/conformance/windows-26100-i386-pops.tsv')}
    known = {(r[0], r[1]): r[2:4] for r in rows('tools/stack_bytes_known.tsv')}
    with open(os.path.join(root, 'src/ordinals.inc'), encoding='utf-8') as f:
        ordinals = {(d, n): '#' + o for d, o, n in re.findall(r'\{ "([^"]+)", (\d+), "([^"]+)" \}', f.read())}
    return windows, known, ordinals


def audit_windows_pops(root: str, exports, disasm, tables=None):
    windows, known, ordinals = tables if tables is not None else _load_windows_pops_tables(root)
    have, unknown = defaultdict(set), 0
    for e in exports:   # by its name, and by the ordinal that Windows exports without a name
        keys = [k for k in ((e.dll, e.name), (e.dll, ordinals.get((e.dll, e.name)))) if k in windows]
        pops = resolve_pops(e.fn_va, disasm) if keys else set()
        for k in keys:
            have[k] |= pops
            unknown += not pops
    for path, macro, dll in (('src/win32u_table.inc', r'TT_WIN32U\(', 'win32u'),
                             ('src/syscall_table.inc', r'TT_SYSCALL\(\w+, ', 'ntdll')):
        with open(os.path.join(root, path), encoding='utf-8') as f:
            for m in re.finditer(r'^' + macro + r'(\w+), (?:TT_64 \? -?\d+ : )?(-?\d+)\)', f.read(), re.M):
                if int(m[2]) >= 0:
                    have[dll, m[1]].add(4 * int(m[2]))
    compared, bad = 0, []
    for key, pops in sorted(have.items()):
        if key not in windows or not pops:
            continue
        compared += 1
        want = windows[key]
        if pops == {want}:
            if key in known:
                bad.append(f'{key[0]}!{key[1]}: right now ({want}), take its line out of tools/stack_bytes_known.tsv')
        elif known.get(key) != [str(want), '/'.join(map(str, sorted(pops)))]:
            bad.append(f'{key[0]}!{key[1]}: takes {sorted(pops)} bytes, Windows {want}')
    bad += [f'{d}!{n}: in tools/stack_bytes_known.tsv, but not compared' for d, n in known if not have.get((d, n))]
    return compared, unknown, len(known), bad


def audit_asm_alignment(src_dir: str, inc_dir: str):
    """Scan all src/*.S and __asm__/asm blocks in src/ and include/."""
    findings = []
    root = os.path.abspath(os.path.join(src_dir, '..'))

    # 1. Scan .S assembly files per function label
    for spath in sorted(glob.glob(os.path.join(src_dir, '*.S'))):
        rel = os.path.relpath(os.path.abspath(spath), root)
        raw_text = open(spath, encoding='utf-8', errors='replace').read()
        # Strip /* ... */ comments while preserving line numbers
        stripped = re.sub(r'/\*.*?\*/', lambda m: '\n' * m.group(0).count('\n'), raw_text, flags=re.S)
        lines = stripped.splitlines()
        cur_fn = '<top>'
        cur_start = 1
        fn_lines = []

        def check_s_block(fn_name, start_ln, blk_lines):
            # Track whether stack alignment or pointer alignment guard appeared before an instruction
            aligned_stack = False
            has_ptr_guard = False
            for ln, raw in blk_lines:
                code = re.sub(r'/\*.*?\*/', '', raw)
                code = code.split('//', 1)[0]
                if not code.strip():
                    continue
                if STACK_ALIGN_RE.search(code):
                    aligned_stack = True
                if PTR_ALIGN_GUARD_RE.search(code):
                    has_ptr_guard = True
                # Check calls
                cm = CALL_RE.search(code)
                if cm:
                    target = cm.group(2)
                    if not LOCAL_PIC_CALL_RE.match(target):
                        if not aligned_stack:
                            findings.append(
                                f'ASM_CALL_UNALIGNED {rel}:{ln} ({fn_name}): '
                                f'{code.strip()} (no prior andq/andl $-16, %rsp/%esp in function)'
                            )
                # Check aligned SIMD / fxsave / fxrstor
                sm = ALIGNED_SIMD_RE.search(code)
                if sm:
                    ins = sm.group(1)
                    uses_stack = ('%rsp' in code or '%esp' in code)
                    if uses_stack and not aligned_stack:
                        findings.append(
                            f'ASM_SIMD_UNALIGNED_STACK {rel}:{ln} ({fn_name}): '
                            f'{code.strip()} (stack operand without prior and $-16)'
                        )
                    elif not uses_stack and not has_ptr_guard:
                        findings.append(
                            f'ASM_SIMD_UNCHECKED_PTR {rel}:{ln} ({fn_name}): '
                            f'{code.strip()} (pointer operand without alignment check/bounce guard)'
                        )

        label_re = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*):\s*(?:/\*.*\*/\s*)?$')
        macro_re = re.compile(r'^\s*\.macro\s+(\S+)')
        endm_re = re.compile(r'^\s*\.endm\b')
        for ln, line in enumerate(lines, 1):
            mm = macro_re.match(line)
            if mm:
                check_s_block(cur_fn, cur_start, fn_lines)
                cur_fn = f'.macro {mm.group(1)}'
                cur_start = ln
                fn_lines = []
                continue
            if endm_re.match(line):
                check_s_block(cur_fn, cur_start, fn_lines)
                cur_fn = '<top>'
                cur_start = ln
                fn_lines = []
                continue
            lm = label_re.match(line)
            if lm:
                check_s_block(cur_fn, cur_start, fn_lines)
                cur_fn = lm.group(1)
                cur_start = ln
                fn_lines = []
                continue
            fn_lines.append((ln, line))
        check_s_block(cur_fn, cur_start, fn_lines)

    # 2. Scan inline __asm__ / asm(...) blocks in src/ and include/
    asm_start_re = re.compile(r'\b(?:__)?asm(?:__)?\s*(?:volatile|__volatile__|goto)?\s*\(')
    files = sorted(
        glob.glob(os.path.join(src_dir, '*.cpp'))
        + glob.glob(os.path.join(src_dir, '*.c'))
        + glob.glob(os.path.join(src_dir, '*.h'))
        + glob.glob(os.path.join(inc_dir, '*.h'))
    )
    for fpath in files:
        rel = os.path.relpath(os.path.abspath(fpath), root)
        raw_text = open(fpath, encoding='utf-8', errors='replace').read()
        text = _strip_c_comments(raw_text)
        lines = text.splitlines()
        for m in asm_start_re.finditer(text):
            line_idx = text.count('\n', 0, m.start())
            # Find matching ')' respecting string literals
            i = m.end()
            depth = 1
            in_str = False
            esc = False
            while i < len(text) and depth > 0:
                ch = text[i]
                if in_str:
                    if esc:
                        esc = False
                    elif ch == '\\':
                        esc = True
                    elif ch == '"':
                        in_str = False
                else:
                    if ch == '"':
                        in_str = True
                    elif ch == '(':
                        depth += 1
                    elif ch == ')':
                        depth -= 1
                i += 1
            block = text[m.start():i]
            # Context: 10 preceding lines for alignas(16) bounce buffer check
            ctx_start = max(0, line_idx - 10)
            ctx_text = '\n'.join(lines[ctx_start:line_idx + 1])
            aligned_stack = bool(STACK_ALIGN_RE.search(block))
            has_guard = bool(PTR_ALIGN_GUARD_RE.search(block) or PTR_ALIGN_GUARD_RE.search(ctx_text))

            # Extract only the asm template portion (before the first ':' outside quotes)
            tmpl_end = -1
            in_s = False
            esc_s = False
            for idx_c, ch_c in enumerate(block):
                if in_s:
                    if esc_s:
                        esc_s = False
                    elif ch_c == '\\':
                        esc_s = True
                    elif ch_c == '"':
                        in_s = False
                else:
                    if ch_c == '"':
                        in_s = True
                    elif ch_c == ':':
                        tmpl_end = idx_c
                        break
            tmpl_slice = block[:tmpl_end] if tmpl_end != -1 else block
            str_lits = re.findall(r'"((?:[^"\\]|\\.)*)"', tmpl_slice)
            asm_text = ''.join(s.replace('\\n', '\n').replace('\\t', '\t') for s in str_lits)
            # Skip file-scope standalone assembly definitions (e.g. `.globl`/`.type`/`.pushsection`)
            if tmpl_end == -1 and re.search(r'^\s*\.(?:globl|global|type|pushsection|section)\b', asm_text, re.MULTILINE):
                continue

            cur_aligned = False
            cur_guard = has_guard
            for aline in asm_text.splitlines():
                al = aline.strip()
                if not al:
                    continue
                if STACK_ALIGN_RE.search(al):
                    cur_aligned = True
                if PTR_ALIGN_GUARD_RE.search(al):
                    cur_guard = True
                cm = CALL_RE.search(al)
                if cm:
                    tgt = cm.group(2)
                    if not LOCAL_PIC_CALL_RE.match(tgt) and not cur_aligned:
                        findings.append(
                            f'INLINE_ASM_CALL_UNALIGNED {rel}:{line_idx + 1}: '
                            f'{al} (no prior andq/andl $-16, %rsp/%esp)'
                        )
                sm = ALIGNED_SIMD_RE.search(al)
                if sm:
                    uses_stack = ('%rsp' in al or '%esp' in al)
                    if uses_stack and not cur_aligned:
                        findings.append(
                            f'INLINE_ASM_SIMD_UNALIGNED_STACK {rel}:{line_idx + 1}: '
                            f'{al} (stack operand without prior and $-16)'
                        )
                    elif not uses_stack and not cur_guard:
                        findings.append(
                            f'INLINE_ASM_SIMD_UNCHECKED_PTR {rel}:{line_idx + 1}: '
                            f'{al} (pointer operand without alignment check/bounce buffer)'
                        )

    return findings


# ---------------------------------------------------------------------------
# Part B2: -Waddress-of-packed-member & -Wpacked-not-aligned compilation check
# ---------------------------------------------------------------------------

def audit_packed_warnings(root: str, arch: str = 'i386', jobs: int = 2):
    """Run g++ -fsyntax-only -Waddress-of-packed-member -Wpacked-not-aligned across src/*.cpp."""
    # Extract exact per-TU CXXFLAGS (including target-specific overrides like builtin_programs.o)
    # by asking make (-B: even if .o exists) to print dry-run compile lines for all src/*.cpp.
    bdir = 'build32' if arch == 'i386' else 'build'
    src_files = sorted(glob.glob(os.path.join(root, 'src', '*.cpp')))
    obj_targets = [os.path.join(bdir, os.path.basename(p)[:-4] + '.o') for p in src_files]
    p = subprocess.run(
        ['make', '-Bn', f'ARCH={arch}'] + obj_targets,
        cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding='utf-8', errors='replace',
    )
    per_file_cmds = {}
    for line in p.stdout.splitlines():
        if 'g++' not in line:
            continue
        cmd_part = line.split('&&', 1)[0]
        try:
            toks = shlex.split(cmd_part)
        except ValueError:
            continue
        src_tok = next((t for t in toks if t.startswith('src/') and t.endswith('.cpp')), None)
        if not src_tok:
            continue
        # Drop -c, -o ..., -MMD, -MP, -MF ..., -O2, -g, and the source path
        cleaned = []
        skip = 0
        for t in toks:
            if skip:
                skip -= 1
                continue
            if t in ('-o', '-MF'):
                skip = 1
                continue
            if t in ('-c', '-MMD', '-MP', '-O2', '-g') or t == src_tok:
                continue
            cleaned.append(t)
        per_file_cmds[src_tok] = cleaned + ['-fsyntax-only', '-Waddress-of-packed-member', '-Wpacked-not-aligned']
    base_cmd = per_file_cmds.get('src/kernel32.cpp') or next(iter(per_file_cmds.values()), None)
    if not base_cmd:
        return [f'PACKED_WARN_ERROR: could not derive compile flags for ARCH={arch}'], 0

    warnings = []
    checked = 0

    def check_one(path):
        rel = os.path.relpath(path, root)
        cmd = per_file_cmds.get(rel, base_cmd)
        res = subprocess.run(cmd + [rel], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             encoding='utf-8', errors='replace')
        out = []
        for l in res.stderr.splitlines():
            if 'packed-member' in l or 'packed-not-aligned' in l:
                out.append(l)
        if res.returncode != 0:
            err_lines = [l.strip() for l in res.stderr.splitlines() if l.strip()]
            first_err = err_lines[0] if err_lines else f'exit code {res.returncode}'
            out.append(f'PACKED_WARN_COMPILE_ERROR {rel}: rc={res.returncode}: {first_err}')
        return rel, out

    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        for rel, w in ex.map(check_one, src_files):
            checked += 1
            warnings.extend(w)

    return warnings, checked


# ---------------------------------------------------------------------------
# Main CLI & Report Generation
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap.add_argument('--binary', default=os.path.join(root, 'build32', 'titania'),
                    help='Path to compiled i386 Titania binary with debug info')
    ap.add_argument('--wine-specs', default='/home/timon/Projects/titania-deps/wine-upstream/src/dlls',
                    help='Path to Wine upstream src/dlls directory containing */*.spec')
    ap.add_argument('--mingw-libs', default='',
                    help='Optional path to i686-w64-mingw32/lib for secondary @N import-lib cross-check')
    ap.add_argument('--src', default=os.path.join(root, 'src'), help='Titania src/ directory')
    ap.add_argument('--include', default=os.path.join(root, 'include'), help='Titania include/ directory')
    ap.add_argument('--check-arity', action='store_true', help='Run Part A: i386 stdcall/cdecl/arity audit')
    ap.add_argument('--check-windows-pops', action='store_true', help="Run Part C: stack bytes against Windows 11's own code")
    ap.add_argument('--check-align', action='store_true', help='Run Part B1/B3: asm alignment & i386 struct alignment')
    ap.add_argument('--check-struct-align', action='store_true',
                    help='Run Part B3 only: DWARF guest-API/COM struct/union alignment & aligned-typedef shadow audit')
    ap.add_argument('--check-packed-warnings', action='store_true',
                    help='Run Part B2: compile check with -Waddress-of-packed-member -Wpacked-not-aligned')
    ap.add_argument('--jobs', type=int, default=2, help='Parallel jobs for --check-packed-warnings')
    ap.add_argument('--report', default='', help='Optional output file path for full audit report')
    args = ap.parse_args()

    run_all = not (args.check_arity or args.check_align or args.check_struct_align
                   or args.check_packed_warnings or args.check_windows_pops)
    do_arity = run_all or args.check_arity
    do_asm_align = run_all or args.check_align
    do_struct_align = run_all or args.check_align or args.check_struct_align
    do_windows = run_all or args.check_windows_pops
    do_packed = run_all or args.check_packed_warnings

    out_lines = []

    def emit(s=''):
        print(s)
        out_lines.append(s)

    any_issue = False
    exports = []
    sym_by_addr = {}
    target_addrs = set()
    dwarf_subprogs = {}
    struct_findings = []
    dwarf_stats = {'structs_inspected': 0, 'total_cus': 0, 'g1_cus': 0}

    if do_arity or do_struct_align or do_windows:
        if os.path.isfile(args.binary):
            with open(args.binary, 'rb') as bf:
                e_ident = bf.read(6)
            if len(e_ident) >= 6 and e_ident[:4] == b'\x7fELF' and e_ident[4] == 2:
                sys.exit(f'error: {args.binary} is ELF64; i386 ABI/alignment audit requires an i386 (ELF32) binary compiled with -g')
            with Elf32(args.binary) as elf:
                exports, tables_read, src_tt_count, dyn_tables = extract_exports_elf32(elf, args.src)
                sym_by_addr = elf.func_by_addr
            target_addrs = {e.fn_va for e in exports}
            emit(f'[ELF32] {args.binary}: {len(exports)} exports from {tables_read} static tables '
                 f'(src TT_EXPORTS count: {src_tt_count}; dynamic/empty tables: {dyn_tables})')
            if do_arity or do_struct_align:
                dwarf_subprogs, struct_findings, dwarf_stats = parse_dwarf(
                    args.binary, target_addrs, args.src, args.include, check_structs=do_struct_align
                )
                emit(f'[DWARF] resolved {len(dwarf_subprogs)}/{len(target_addrs)} unique export functions'
                     + (f'; inspected {dwarf_stats["structs_inspected"]} structs/unions across '
                        f'{dwarf_stats["total_cus"]} CUs ({dwarf_stats["g1_cus"]} -g1); '
                        f'{len(struct_findings)} 64-bit alignment candidates' if do_struct_align else ''))
        elif do_arity or do_windows or do_struct_align:
            sys.exit(f'error: {args.binary} not found; build with `nice -n 12 make -j2 ARCH=i386 runtime`')

    win_tables = _load_windows_pops_tables(root) if do_windows else None
    disasm = {}
    if do_arity or do_windows:
        if do_arity:
            disasm_addrs = target_addrs
            keep_head_addrs = target_addrs
        else:
            windows, _, ordinals = win_tables
            disasm_addrs = {
                e.fn_va for e in exports
                if (e.dll, e.name) in windows or (e.dll, ordinals.get((e.dll, e.name))) in windows
            }
            keep_head_addrs = set()
        disasm = scan_disasm_i386(args.binary, target_addrs=disasm_addrs, sym_by_addr=sym_by_addr,
                                  keep_head_addrs=keep_head_addrs)
    if do_windows:
        compared, unknown, known, bad = audit_windows_pops(root, exports, disasm, tables=win_tables)
        emit(f"PART C: stack bytes against Windows 11's own code: {compared} compared, {unknown} not readable, "
             f"{known} known differences, {len(bad)} findings")
        for it in bad:
            emit(f'  {it}')
        if bad:
            any_issue = True

    if do_arity:
        emit()
        emit('=' * 78)
        emit('PART A: i386 CALLING CONVENTION & ARITY AUDIT (vs Wine upstream .spec)')
        emit('=' * 78)
        wine_by_dll, wine_by_name = parse_wine_specs(args.wine_specs)
        emit(f'[WINE] parsed {len(wine_by_dll)} Win32 .spec files from {args.wine_specs}')
        stats, findings = audit_arity(exports, disasm, dwarf_subprogs, wine_by_dll, wine_by_name,
                                      binary=args.binary, src_dir=args.src)
        emit(f"[STATS] total={stats['total']} compared={stats['compared']} "
             f"(exact={stats['compared_exact']}, fallback={stats['compared_fallback']}) "
             f"titania_internal={stats['titania_internal']} wine_stub={stats['wine_stub']} "
             f"wine_data={stats['wine_data']} wine_missing={stats['wine_missing']} "
             f"wine_ambiguous={stats['wine_ambiguous']} no_ret={stats['titania_no_ret']}")
        for cat in ('POP_MISMATCH', 'CC_MISMATCH', 'CDECL_ARITY_MISMATCH',
                    'VARARGS_MISMATCH', 'NORET_ARITY_MISMATCH', 'SRET_ABI_HAZARD'):
            items = findings[cat]
            emit(f'\n--- {cat} ({len(items)}) ---')
            for it in sorted(items):
                emit(f'  {it}')
            if items:
                any_issue = True

        if args.mingw_libs and os.path.isdir(args.mingw_libs):
            mingw = defaultdict(dict)
            sym_re = re.compile(r'^[0-9a-f]+\s+T\s+_([^@\s]+)(?:@(\d+))?$')
            for lib in sorted(glob.glob(os.path.join(args.mingw_libs, 'lib*.a'))):
                dll = os.path.basename(lib)[3:-2].lower()
                out = subprocess.check_output(['nm', lib], encoding='utf-8', errors='replace')
                for line in out.splitlines():
                    mm = sym_re.match(line.strip())
                    if mm:
                        mingw[dll][mm.group(1)] = int(mm.group(2)) if mm.group(2) is not None else 0
            mm_comp = 0
            mm_bad_raw = []
            for exp in exports:
                if exp.name.startswith('Titania'):
                    continue
                pops = resolve_pops(exp.fn_va, disasm)
                if not pops:
                    continue
                cands = [exp.dll] + [d for d in DLL_ALIASES.get(exp.dll, []) if d != exp.dll]
                mpop = mdll = None
                for d in cands:
                    if exp.name in mingw.get(d, {}):
                        mpop, mdll = mingw[d][exp.name], d
                        break
                if mpop is None:
                    continue
                mm_comp += 1
                dsub = dwarf_subprogs.get(exp.fn_va)
                exp_m = mpop + 4 if (mpop > 0 and dsub and dsub.ret_type_is_agg and dsub.ret_type_size > 8) else mpop
                if pops != {exp_m}:
                    mm_bad_raw.append((exp, mdll, sorted(pops), mpop))
            resolve_export_details(args.binary, args.src, [x[0] for x in mm_bad_raw])
            mm_bad = [
                f'{exp.dll}!{exp.name} (mingw:{mdll}): titania pops={pops_s} vs mingw @{mpop} [{exp.src_loc}]'
                for exp, mdll, pops_s, mpop in mm_bad_raw
            ]
            emit(f'\n--- MINGW_I686_IMPORT_LIB_CHECK (compared={mm_comp}, mismatches={len(mm_bad)}) ---')
            for it in sorted(mm_bad):
                emit(f'  {it}')
            if mm_bad:
                any_issue = True

    if do_asm_align:
        emit()
        emit('=' * 78)
        emit('PART B1: ASSEMBLY STACK ALIGNMENT & ALIGNED SIMD/FPU AUDIT')
        emit('=' * 78)
        asm_findings = audit_asm_alignment(args.src, args.include)
        emit(f'Total asm alignment findings: {len(asm_findings)}')
        for it in asm_findings:
            emit(f'  {it}')
        if asm_findings:
            any_issue = True

    if do_struct_align:
        emit()
        emit('=' * 78)
        emit('PART B3: i386 64-BIT STRUCT/UNION ABI ALIGNMENT & TYPEDEF-SHADOW AUDIT')
        emit('=' * 78)
        if dwarf_stats['structs_inspected'] == 0:
            emit('  ERROR: 0 structs/unions inspected in src/include (binary stripped or built with -g1; rebuild with -g!)')
            any_issue = True
        elif dwarf_stats['g1_cus'] > 0:
            emit(f'  WARNING: {dwarf_stats["g1_cus"]}/{dwarf_stats["total_cus"]} CUs compiled with -g1 (partial DWARF type coverage)')
        abi_findings = [sf for sf in struct_findings if sf.abi_reachable]
        internal_findings = [sf for sf in struct_findings if not sf.abi_reachable]
        emit(f'Guest-API / COM-reachable misaligned structs/unions: {len(abi_findings)} '
             f'(host-internal informational: {len(internal_findings)})')
        for sf in abi_findings:
            emit(f'  ABI_ALIGN {sf.decl_file}:{sf.decl_line} {sf.tag} {sf.name} (sizeof={sf.byte_size}):')
            for iss in sf.issues:
                emit(f'    - {iss}')
        if abi_findings:
            any_issue = True
        shadow_findings = audit_typedef_shadows(args.src, args.include)
        emit(f'Local shadows of 8B-aligned Win64 typedefs: {len(shadow_findings)}')
        for it in shadow_findings:
            emit(f'  TYPEDEF_SHADOW {it}')
        if shadow_findings:
            any_issue = True

    if do_packed:
        emit()
        emit('=' * 78)
        emit('PART B2: COMPILER -Waddress-of-packed-member / -Wpacked-not-aligned AUDIT')
        emit('=' * 78)
        for arch in ('i386', 'x86_64'):
            warns, checked = audit_packed_warnings(root, arch=arch, jobs=args.jobs)
            emit(f'[{arch}] checked {checked} files -> {len(warns)} warning lines')
            for w in warns:
                emit(f'  {w}')
            if warns:
                any_issue = True

    if args.report:
        os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
        with open(args.report, 'w', encoding='utf-8') as f:
            f.write('\n'.join(out_lines) + '\n')
        print(f'\nReport written to {args.report}')

    sys.exit(1 if any_issue else 0)


if __name__ == '__main__':
    main()
