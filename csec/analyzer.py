"""Clang-AST security checks for C.

The source is parsed by Clang itself (through libclang), so macros, typedefs and
implicit casts are resolved the way the compiler sees them; nothing here is regex
over text. Each rule walks the AST of one function at a time.

Rules
-----
C001  unbounded copy into a buffer: gets, strcpy, strcat, sprintf, vsprintf  (CWE-120, CWE-242)
C002  format string that is not a string literal (printf family)              (CWE-134)
C003  length from untrusted input reaches memcpy/memmove/strncpy/read/recv
      without a bounds check first                                            (CWE-805)
C004  malloc/calloc/realloc result dereferenced before a NULL check           (CWE-690)
C005  allocation size computed by multiplying an untrusted value              (CWE-190)
C006  shell command built from a non-literal (system, popen)                  (CWE-78)

Untrusted ("tainted") values: argv, getenv(), and buffers or counts filled by
read/recv/fgets/scanf, plus anything assigned from them (atoi/strtol included).
A value counts as checked if it appears in an if/while/for condition, or as an
operand of a comparison, between the point it became tainted and the sink.
That is an intra-procedural heuristic: it does not prove the check is correct.
"""

from __future__ import annotations

import ast
import functools
import re
import shutil
import subprocess  # nosec B404 - fixed argv only, to locate system headers
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import clang.cindex as ci

K = ci.CursorKind

RULES = {
    "C001": ("error", "CWE-120", "Unbounded copy into a fixed-size buffer"),
    "C002": ("error", "CWE-134", "Non-literal format string"),
    "C003": ("error", "CWE-805", "Untrusted length reaches a copy/read without a bounds check"),
    "C004": ("warning", "CWE-690", "Allocation result used before a NULL check"),
    "C005": ("error", "CWE-190", "Allocation size multiplies an untrusted value (integer overflow)"),
    "C006": ("error", "CWE-78", "Shell command built from a non-literal"),
}

UNBOUNDED = {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "wcscpy", "wcscat"}
FORMAT_ARG = {
    "printf": 0,
    "vprintf": 0,
    "fprintf": 1,
    "vfprintf": 1,
    "dprintf": 1,
    "sprintf": 1,
    "vsprintf": 1,
    "snprintf": 2,
    "vsnprintf": 2,
    "syslog": 1,
    "err": 1,
    "warn": 0,
}
LENGTH_SINKS = {"memcpy": 2, "memmove": 2, "strncpy": 2, "strncat": 2, "read": 2, "recv": 2, "fread": 2}
ALLOCS = {"malloc", "calloc", "realloc"}
SHELL = {"system": 0, "popen": 0}
TAINT_RETURN = {"getenv", "atoi", "atol", "strtol", "strtoul", "strtoll", "strtoull", "read", "recv", "fread"}
TAINT_BUFFER_ARG = {"fgets": 0, "read": 1, "recv": 1, "fread": 0, "gets": 0}
SCANF = {"scanf": 1, "fscanf": 2, "sscanf": 2}
COMPARISONS = {"<", "<=", ">", ">=", "==", "!="}
CONDITION_PARENTS = {K.IF_STMT, K.WHILE_STMT, K.FOR_STMT, K.DO_STMT, K.CONDITIONAL_OPERATOR}


@dataclass(frozen=True, order=True)
class Finding:
    """One rule hit."""

    path: str
    line: int
    column: int
    rule: str
    message: str

    @property
    def severity(self) -> str:
        """SARIF level of the rule."""
        return RULES[self.rule][0]

    @property
    def cwe(self) -> str:
        """CWE id of the rule."""
        return RULES[self.rule][1]


def _strip(c: ci.Cursor) -> ci.Cursor:
    """Drop implicit casts, parens and other wrappers around an expression."""
    while c.kind in (K.UNEXPOSED_EXPR, K.PAREN_EXPR, K.CSTYLE_CAST_EXPR) and list(c.get_children()):
        c = list(c.get_children())[-1]
    return c


def canonical(name: str) -> str:
    """Map fortified/builtin spellings back to the library name (__builtin___strcpy_chk -> strcpy)."""
    for prefix in ("__builtin___", "__builtin_", "__"):
        if name.startswith(prefix):
            name = name[len(prefix) :]
            break
    return name[: -len("_chk")] if name.endswith("_chk") else name


def normalize_args(raw: str, args: list[ci.Cursor]) -> list[ci.Cursor]:
    """Drop the extra flag/size arguments that fortified (_chk) variants insert."""
    if not raw.endswith("_chk"):
        return args
    base = canonical(raw)
    if base in ("sprintf", "vsprintf"):  # (dest, flag, objsize, fmt, ...)
        return args[:1] + args[3:]
    if base in ("snprintf", "vsnprintf"):  # (dest, maxlen, flag, objsize, fmt, ...)
        return args[:2] + args[4:]
    if base in ("printf", "vprintf"):  # glibc: (flag, fmt, ...)
        return args[1:]
    if base in ("fprintf", "vfprintf", "dprintf", "syslog"):  # (stream, flag, fmt, ...)
        return args[:1] + args[2:]
    return args  # strcpy/memcpy-style _chk only append a size at the end


def _name(c: ci.Cursor) -> str:
    return canonical(c.spelling) if c.kind == K.CALL_EXPR else ""


def _callee(c: ci.Cursor) -> str:
    return _name(c)


def _refs(c: ci.Cursor) -> set[str]:
    """Names of variables referenced anywhere inside an expression."""
    return {
        n.spelling
        for n in c.walk_preorder()
        if n.kind == K.DECL_REF_EXPR and n.referenced is not None and n.referenced.kind in (K.VAR_DECL, K.PARM_DECL)
    }


def _binop(c: ci.Cursor) -> str:
    """Operator spelling of a BINARY_OPERATOR / COMPOUND_ASSIGNMENT_OPERATOR cursor."""
    kids = list(c.get_children())
    if not kids:
        return ""
    end = kids[0].extent.end.offset
    for t in c.get_tokens():
        if t.extent.start.offset >= end and t.kind == ci.TokenKind.PUNCTUATION:
            return t.spelling
    return ""


def _is_literal(c: ci.Cursor) -> bool:
    c = _strip(c)
    return c.kind in (K.STRING_LITERAL, K.INTEGER_LITERAL, K.CHARACTER_LITERAL) or (
        c.kind == K.CXX_UNARY_EXPR  # sizeof(...)
    )


NUMERIC_CONV = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|j|t)?[diouxXc]")
ANY_CONV = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|j|t|L)?[a-zA-Z%\[]")


def _literal_value(c: ci.Cursor) -> str | None:
    """Decoded value of a string literal argument, or None if it is not a literal."""
    c = _strip(c)
    if c.kind != K.STRING_LITERAL:
        return None
    raw = c.spelling
    if raw.startswith(("L", "u", "U")):
        raw = raw.lstrip("LuU8")
    try:
        return ast.literal_eval(raw)
    except (ValueError, SyntaxError):
        return raw[1:-1]


def _array_size(c: ci.Cursor) -> int | None:
    """Element count of a fixed-size array destination, if Clang knows it."""
    c = _strip(c)
    if c.kind == K.DECL_REF_EXPR and c.referenced is not None:
        size = c.referenced.type.get_array_size()
        return size if size > 0 else None
    return None


def _unbounded_risk(name: str, args: list[ci.Cursor]) -> str | None:
    """Explain why an unbounded copy can overflow, or None if it provably fits.

    A copy is reported unless the destination is a fixed array and what is written
    has a known maximum length that fits (a literal, or a literal format whose only
    conversions are numbers, each counted at 21 characters).
    """
    if name in ("gets",):
        return "reads an unbounded line into a buffer"
    dest = _array_size(args[0]) if args else None
    if name in ("strcpy", "wcscpy") and len(args) >= 2:
        lit = _literal_value(args[1])
        if lit is not None and dest is not None and len(lit) + 1 <= dest:
            return None
        return "copies a string of unknown length" + (f" into a {dest}-byte buffer" if dest else "")
    if name in ("sprintf", "vsprintf") and len(args) >= 2:
        fmt = _literal_value(args[1])
        if fmt is None:
            return "writes with a non-literal format, so the output length is unknown"
        convs = ANY_CONV.findall(fmt.replace("%%", ""))
        values = args[2:]
        worst = len(ANY_CONV.sub("", fmt.replace("%%", "%"))) + 1
        for i, cv in enumerate(convs):
            if NUMERIC_CONV.fullmatch(cv):
                worst += 21
            elif cv.endswith("s") and i < len(values):
                lit = _literal_value(values[i])
                bound = len(lit) if lit is not None else (_array_size(values[i]) or 0) - 1
                if bound < 0:
                    worst = None
                    break
                worst += bound
            else:
                worst = None
                break
        if worst is not None and dest is not None and worst <= dest:
            return None
        detail = f" (up to {worst} bytes)" if worst is not None else ""
        return "writes a %s or unbounded conversion" + detail + (f" into a {dest}-byte buffer" if dest else "")
    return "appends without a bound" + (f" to a {dest}-byte buffer" if dest else "")


def _off(c: ci.Cursor) -> int:
    return c.extent.start.offset


class _Function:
    """Per-function facts: taint origins, checks and dereferences, in source order."""

    def __init__(self, fn: ci.Cursor) -> None:
        self.fn = fn
        self.tainted: dict[str, int] = {}  # var -> offset where it became tainted
        self.checks: list[tuple[int, set[str]]] = []  # (offset, vars referenced in a condition/comparison)
        params = [p.spelling for p in fn.get_arguments()]
        if fn.spelling == "main" and len(params) >= 2:
            self.tainted[params[1]] = _off(fn)
        self._scan()

    def _taint(self, name: str, at: int) -> None:
        self.tainted.setdefault(name, at)

    def _expr_tainted(self, expr: ci.Cursor, at: int) -> bool:
        if any(n.kind == K.CALL_EXPR and _name(n) in TAINT_RETURN for n in expr.walk_preorder()):
            return True
        return any(v in self.tainted and self.tainted[v] <= at for v in _refs(expr))

    def _scan(self) -> None:
        for n in self.fn.walk_preorder():
            at = _off(n)
            if n.kind == K.VAR_DECL:
                init = [c for c in n.get_children() if c.kind != K.TYPE_REF]
                if init and self._expr_tainted(init[-1], at):
                    self._taint(n.spelling, at)
            elif n.kind in (K.BINARY_OPERATOR, K.COMPOUND_ASSIGNMENT_OPERATOR):
                op = _binop(n)
                kids = list(n.get_children())
                if op in ("=", "+=", "-=", "*=") and len(kids) == 2:
                    lhs = _strip(kids[0])
                    if lhs.kind == K.DECL_REF_EXPR and self._expr_tainted(kids[1], at):
                        self._taint(lhs.spelling, at)
                elif op in COMPARISONS:
                    self.checks.append((at, _refs(n)))
            elif n.kind == K.CALL_EXPR:
                args = list(n.get_arguments())
                cname = _name(n)
                if cname in TAINT_BUFFER_ARG and len(args) > TAINT_BUFFER_ARG[cname]:
                    for v in _refs(args[TAINT_BUFFER_ARG[cname]]):
                        self._taint(v, at)
                if cname in SCANF:
                    for a in args[SCANF[cname] :]:
                        for v in _refs(a):
                            self._taint(v, at)
            if n.kind in CONDITION_PARENTS:
                kids = list(n.get_children())
                if kids:
                    self.checks.append((at, _refs(kids[0])))

    def checked_between(self, var: str, start: int, end: int) -> bool:
        """True if `var` appears in a condition or comparison between two offsets."""
        return any(start <= off < end and var in names for off, names in self.checks)

    def tainted_unchecked(self, expr: ci.Cursor, at: int) -> list[str]:
        """Tainted variables in `expr` that were not checked before offset `at`."""
        return sorted(
            v
            for v in _refs(expr)
            if v in self.tainted and self.tainted[v] <= at and not self.checked_between(v, self.tainted[v], at)
        )


def _functions(tu: ci.TranslationUnit, path: str) -> Iterator[ci.Cursor]:
    for c in tu.cursor.get_children():
        if c.kind == K.FUNCTION_DECL and c.is_definition() and c.location.file and c.location.file.name == path:
            yield c


def _null_checks(fn: _Function, alloc_var: str, start: int) -> int | None:
    """Offset of the first condition after `start` that mentions the allocated variable."""
    offs = [off for off, names in fn.checks if off >= start and alloc_var in names]
    return min(offs) if offs else None


def _unevaluated_ranges(fn: ci.Cursor) -> list[tuple[int, int]]:
    """Source ranges of sizeof/alignof operands, which are never evaluated at runtime."""
    return [(n.extent.start.offset, n.extent.end.offset) for n in fn.walk_preorder() if n.kind == K.CXX_UNARY_EXPR]


def _derefs(fn: ci.Cursor, var: str, start: int, end: int) -> list[ci.Cursor]:
    out = []
    skip = _unevaluated_ranges(fn)
    for n in fn.walk_preorder():
        if _off(n) <= end or any(a <= _off(n) < b for a, b in skip):
            continue
        if n.kind == K.ARRAY_SUBSCRIPT_EXPR:
            base = _strip(next(n.get_children()))
            if base.kind == K.DECL_REF_EXPR and base.spelling == var:
                out.append(n)
        elif n.kind == K.UNARY_OPERATOR and [t.spelling for t in n.get_tokens()][:1] == ["*"]:
            inner = _strip(next(n.get_children()))
            if inner.kind == K.DECL_REF_EXPR and inner.spelling == var:
                out.append(n)
        elif n.kind == K.MEMBER_REF_EXPR and "->" in [t.spelling for t in n.get_tokens()]:
            kids = list(n.get_children())
            if kids and _strip(kids[0]).kind == K.DECL_REF_EXPR and _strip(kids[0]).spelling == var:
                out.append(n)
        elif n.kind == K.CALL_EXPR and _name(n) in {"memcpy", "memset", "strcpy", "strncpy", "memmove"}:
            args = list(n.get_arguments())
            if args and _strip(args[0]).kind == K.DECL_REF_EXPR and _strip(args[0]).spelling == var:
                out.append(n)
    return sorted(out, key=_off)


@functools.cache
def system_include_args() -> tuple[str, ...]:
    """Header search arguments so libclang sees the same system headers as the compiler.

    On macOS the headers live in the Xcode SDK, which libclang does not find on its own.
    """
    args: list[str] = []
    xcrun = shutil.which("xcrun")
    if xcrun:
        sdk = subprocess.run([xcrun, "--show-sdk-path"], capture_output=True, text=True, check=False)  # noqa: S603  # nosec B603 - fixed argv
        if sdk.returncode == 0 and sdk.stdout.strip():
            args += ["-isysroot", sdk.stdout.strip()]
    clang = shutil.which("clang")
    if clang:
        res = subprocess.run([clang, "-print-resource-dir"], capture_output=True, text=True, check=False)  # noqa: S603  # nosec B603 - fixed argv
        if res.returncode == 0 and res.stdout.strip():
            args += ["-isystem", res.stdout.strip() + "/include"]
    return tuple(args)


class ParseError(RuntimeError):
    """Clang could not parse the file, so part of it would be silently skipped."""


def analyze(path: str | Path, extra_args: list[str] | None = None, strict: bool = True) -> list[Finding]:
    """Parse one C file with Clang and return the findings, sorted by line.

    With strict=True (default), Clang errors raise ParseError: an AST with errors
    drops the broken declarations, and a security linter must not report "clean"
    for code it never saw.
    """
    path = str(path)
    tu = ci.Index.create().parse(path, args=["-std=gnu11", *system_include_args(), *(extra_args or [])])
    errors = [d for d in tu.diagnostics if d.severity >= ci.Diagnostic.Error]
    if errors:
        msg = "; ".join(f"{d.location.line}: {d.spelling}" for d in errors[:3])
        if strict:
            raise ParseError(f"{path}: {msg}")
        print(f"warning: {path}: parse errors, results incomplete: {msg}", file=sys.stderr)
    found: set[Finding] = set()

    def add(c: ci.Cursor, rule: str, msg: str) -> None:
        loc = c.location
        found.add(Finding(path, loc.line, loc.column, rule, msg))

    for fn_cursor in _functions(tu, path):
        fn = _Function(fn_cursor)
        for n in fn_cursor.walk_preorder():
            if n.kind == K.CALL_EXPR:
                name, args, at = _name(n), normalize_args(n.spelling, list(n.get_arguments())), _off(n)
                if name in UNBOUNDED:
                    why = _unbounded_risk(name, args)
                    if why:
                        add(n, "C001", f"{name}() {why}; use a bounded alternative")
                if name in FORMAT_ARG and len(args) > FORMAT_ARG[name] and not _is_literal(args[FORMAT_ARG[name]]):
                    add(n, "C002", f"{name}() format argument is not a string literal")
                if name in LENGTH_SINKS and len(args) > LENGTH_SINKS[name]:
                    bad = fn.tainted_unchecked(args[LENGTH_SINKS[name]], at)
                    if bad:
                        add(
                            n,
                            "C003",
                            f"length passed to {name}() comes from untrusted input ({', '.join(bad)}) "
                            "with no bounds check before it",
                        )
                if name in ALLOCS and args:
                    size = _strip(args[-1] if name != "calloc" else args[0])
                    for expr in [size] if name != "calloc" else [_strip(a) for a in args]:
                        mult = [m for m in expr.walk_preorder() if m.kind == K.BINARY_OPERATOR and _binop(m) == "*"]
                        if name == "calloc":
                            continue  # calloc checks the multiplication itself
                        for m in mult:
                            bad = fn.tainted_unchecked(m, at)
                            if bad:
                                add(
                                    n,
                                    "C005",
                                    f"{name}() size multiplies untrusted {', '.join(bad)}; "
                                    "check for overflow first or use calloc",
                                )
                if name in SHELL and args and not _is_literal(args[SHELL[name]]):
                    add(n, "C006", f"{name}() runs a command string that is not a literal")
            # C004: allocation stored in a variable, then dereferenced before any NULL check
            target, call = None, None
            if n.kind == K.VAR_DECL:
                kids = [c for c in n.get_children() if c.kind != K.TYPE_REF]
                if kids and _callee(_strip(kids[-1])) in ALLOCS:
                    target, call = n.spelling, _strip(kids[-1])
            elif n.kind == K.BINARY_OPERATOR and _binop(n) == "=":
                lhs, rhs = list(n.get_children())
                if _strip(lhs).kind == K.DECL_REF_EXPR and _callee(_strip(rhs)) in ALLOCS:
                    target, call = _strip(lhs).spelling, _strip(rhs)
            if target and call is not None:
                start = _off(call)
                first_check = _null_checks(fn, target, start)
                for d in _derefs(fn_cursor, target, start, call.extent.end.offset):
                    if first_check is None or _off(d) < first_check:
                        add(d, "C004", f"'{target}' from {_name(call)}() is used before checking it for NULL")
                        break
    return sorted(found)
