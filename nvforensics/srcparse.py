"""Parsing helpers for C headers and sources of NVIDIA/open-gpu-kernel-modules (used by the table generators).

Integer arithmetic only — no eval of source text.
"""
from __future__ import annotations

import ast
import operator
import re
from pathlib import Path

_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.LShift: operator.lshift,
        ast.RShift: operator.rshift, ast.BitOr: operator.or_, ast.BitAnd: operator.and_,
        ast.FloorDiv: operator.floordiv}
_SUFFIX = re.compile(r"\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]{1,3}\b")


def safe_eval(expr: str, names: dict[str, int] | None = None) -> int:
    """Integer arithmetic only: + - * << >> | & //, parentheses, decimal/hex literals with C suffixes (1ULL), (NvU8)
    casts, known names. Anything else raises ValueError."""
    expr = re.sub(r"\(\s*NvU(8|16|32|64)\s*\)", "", expr).strip()
    expr = _SUFFIX.sub(r"\1", expr)
    node = ast.parse(expr, mode="eval").body

    def ev(n):
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return n.value
        if isinstance(n, ast.BinOp) and type(n.op) in _OPS:
            return _OPS[type(n.op)](ev(n.left), ev(n.right))
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            return -ev(n.operand)
        if isinstance(n, ast.Name) and names is not None and n.id in names:
            return names[n.id]
        if isinstance(n, ast.Attribute) and names is not None:
            key = ast.unparse(n)
            if key in names:
                return names[key]
        if isinstance(n, ast.Subscript) and names is not None:
            key = ast.unparse(n)
            if key in names:
                return names[key]
        raise ValueError(f"cannot evaluate {ast.unparse(n)!r} in {expr!r}")

    return ev(node)


_SPLICE = re.compile(r"\\[ \t]*$")
_DIRECTIVE = re.compile(r"^\s*#\s*(\w*)(.*)$")
_DEF_NAME = re.compile(r"(\w+)(\()?\s*(.*)$")
_TOKEN = re.compile(r"\s*(?:(0[xX][0-9a-fA-F]+|\d+)[uUlL]*\b|([A-Za-z_]\w*)|(\|\||&&|==|!=|!|\(|\)))")
_NOT_CONDITIONAL = {"define", "undef", "include", "include_next", "import", "line", "error", "warning", "pragma",
                    "ident", "sccs", "assert", "unassert", ""}
_INT_MAX = 1 << 63                 # a value the preprocessor holds the same in intmax_t and in uintmax_t


class _Unknown(Exception):
    pass


def logical_lines(text: str) -> list[tuple[str, int, int]]:
    """The text as the preprocessor's directives see it: (content, first, last physical line index) per logical line,
    after the first three translation phases. A backslash at a line's end splices the next line on; each comment is
    one space, and a block comment running over a line break joins the lines it spans; a string or character literal
    ends at its quote or at the end of the line, so a `/*` or an apostrophe in one starts nothing."""
    phys = text.split("\n")
    spliced: list[tuple[str, int, int]] = []
    i = 0
    while i < len(phys):
        first, buf = i, phys[i]
        while _SPLICE.search(buf) and i + 1 < len(phys):
            buf = _SPLICE.sub("", buf) + phys[i + 1]
            i += 1
        spliced.append((buf, first, i))
        i += 1
    out: list[tuple[str, int, int]] = []
    in_block = False
    cur: list = ["", 0, 0]
    for content, first, last in spliced:
        if in_block:
            cur[2] = last
        else:
            cur = ["", first, last]
        res, quote, j = [], None, 0
        while j < len(content):
            c = content[j]
            if in_block:
                k = content.find("*/", j)
                if k < 0:
                    break
                in_block, j = False, k + 2
                res.append(" ")
            elif quote:
                if c == "\\":
                    res.append(content[j:j + 2])
                    j += 2
                    continue
                if c == quote:
                    quote = None
                res.append(c)
                j += 1
            elif c in "\"'":
                quote = c
                res.append(c)
                j += 1
            elif content.startswith("/*", j):
                in_block, j = True, j + 2
            elif content.startswith("//", j):
                res.append(" ")
                break
            else:
                res.append(c)
                j += 1
        cur[0] += "".join(res)
        if not in_block:
            out.append((cur[0], cur[1], cur[2]))
    if in_block:
        out.append((cur[0], cur[1], cur[2]))
    return out


def _condition(expr: str, defs: dict[str, object]) -> bool:
    """A preprocessor condition decided from integer literals and the names this same text defined before it, in the C
    grammar for the forms it accepts: `defined(X)`, `defined X`, X, literals, `!`, `==`, `!=`, `&&`, `||` and
    parentheses, with C precedence (`!` over `==` over `&&` over `||`). Any other token (another operator, a
    character literal, a call), a name this text does not define, or a name whose value is not an integer in
    [0, 2**63) raises _Unknown: another header or a -D flag may define it, and only these forms are evaluated as C
    would evaluate them."""
    toks: list[tuple[str, object]] = []
    pos, e = 0, expr.strip()
    while pos < len(e):
        m = _TOKEN.match(e, pos)
        if not m or m.end() == pos:
            if e[pos:].strip():
                raise _Unknown(expr)
            break
        if m.group(1):
            try:
                toks.append(("int", int(m.group(1), 8) if re.fullmatch(r"0\d+", m.group(1)) else int(m.group(1), 0)))
            except ValueError:                          # 08: not a C integer
                raise _Unknown(expr) from None
        elif m.group(2):
            toks.append(("name", m.group(2)))
        else:
            toks.append(("op", m.group(3)))
        pos = m.end()
    if not toks:
        raise _Unknown(expr)
    at = [0]

    def peek():
        return toks[at[0]] if at[0] < len(toks) else ("end", None)

    def take():
        t = peek()
        at[0] += 1
        return t

    def primary() -> int:
        kind, v = take()
        if kind == "int":
            if not 0 <= v < _INT_MAX:
                raise _Unknown(expr)
            return v
        if kind == "name" and v == "defined":
            k2, n = take()
            paren = k2 == "op" and n == "("
            if paren:
                k2, n = take()
            if k2 != "name":
                raise _Unknown(expr)
            if paren and take() != ("op", ")"):
                raise _Unknown(expr)
            if n not in defs:
                raise _Unknown(expr)
            return 1
        if kind == "name":
            val = defs.get(v)
            if not isinstance(val, int) or isinstance(val, bool) or not 0 <= val < _INT_MAX:
                raise _Unknown(expr)
            return val
        if (kind, v) == ("op", "("):
            r = lor()
            if take() != ("op", ")"):
                raise _Unknown(expr)
            return r
        raise _Unknown(expr)

    def unary() -> int:
        if peek() == ("op", "!"):
            take()
            return int(not unary())
        return primary()

    def equality() -> int:
        r = unary()
        while peek() in (("op", "=="), ("op", "!=")):
            op = take()[1]
            b = unary()
            r = int(r == b) if op == "==" else int(r != b)
        return r

    def land() -> int:
        r = equality()
        while peek() == ("op", "&&"):
            take()
            b = equality()
            r = int(bool(r) and bool(b))
        return r

    def lor() -> int:
        r = land()
        while peek() == ("op", "||"):
            take()
            b = land()
            r = int(bool(r) or bool(b))
        return r

    v = lor()
    if peek() != ("end", None):
        raise _Unknown(expr)
    return bool(v)


def active_text(text: str) -> str:
    """`text` with the lines of every conditional branch the preprocessor skips blanked, and the conditional directives
    themselves (line numbers kept). The directives are read as the preprocessor reads them (logical_lines: splices
    joined, comments removed). A condition is decided only from the names this same text defined before it, in the
    forms _condition accepts; `#ifdef X` and `#ifndef X` only for an X defined above. Every other condition is
    undecided, and every branch of that conditional from there on is kept, as the line-by-line reading did before.
    Inside an undecided branch, its own definitions decide its nested conditions (that branch is read as if taken);
    when the branch ends, every name it defined or undefined is unknown again. An `#include` makes every name unknown;
    `#elifdef`, `#elifndef` or a directive it does not know leaves the conditional undecided from there.
    (560.35.03's nv_ref.h spells NV_PMC_BOOT_42_ARCHITECTURE `_NEW` under
    `#if BUG_4574714_TEMPORARY_WAR`, which it defines 1, and the line reading took the `#else` branch's name.)"""
    phys = text.split("\n")
    keep = [True] * len(phys)
    defs: dict[str, object] = {}
    # a frame: parent active, mode "known" (at most one branch active) or "unknown" (every branch kept), a branch
    # taken, and the names its undecided branches defined or undefined
    stack: list[dict] = []
    active = True

    def touch(name: str) -> None:
        for f in stack:
            if f["mode"] == "unknown":
                f["touched"].add(name)

    def forget(f: dict) -> None:
        if f["mode"] == "unknown":
            for n in f["touched"]:
                defs.pop(n, None)
            f["touched"].clear()

    def undecided_from_here(f: dict) -> None:
        f["mode"] = "unknown"

    for content, first, last in logical_lines(text):
        m = _DIRECTIVE.match(content)
        kind, rest = (m.group(1), m.group(2).strip()) if m else (None, "")
        conditional = kind is not None and kind not in _NOT_CONDITIONAL
        if conditional:
            for k in range(first, last + 1):
                keep[k] = False
        if kind in ("if", "ifdef", "ifndef"):
            v: bool | None
            try:
                if kind == "if":
                    v = _condition(rest, defs)
                else:
                    name = rest.split()[0]
                    v = (True if name in defs else None) if kind == "ifdef" else (False if name in defs else None)
            except (_Unknown, IndexError):
                v = None
            if v is None:
                stack.append({"parent": active, "mode": "unknown", "taken": True, "touched": set()})
            else:
                stack.append({"parent": active, "mode": "known", "taken": v, "touched": set()})
                active = active and v
            continue
        if kind in ("elif", "elifdef", "elifndef") and stack:
            f = stack[-1]
            forget(f)
            if f["mode"] == "unknown":
                active = f["parent"]
            elif f["taken"]:
                active = False
            else:
                try:
                    if kind != "elif":
                        raise _Unknown(rest)
                    v = _condition(rest, defs)
                except _Unknown:
                    undecided_from_here(f)
                    active = f["parent"]
                else:
                    f["taken"] = v
                    active = f["parent"] and v
            continue
        if kind == "else" and stack:
            f = stack[-1]
            forget(f)
            active = f["parent"] if f["mode"] == "unknown" else f["parent"] and not f["taken"]
            f["taken"] = True
            continue
        if kind == "endif" and stack:
            f = stack.pop()
            forget(f)
            active = f["parent"]
            continue
        if conditional:                                  # a directive it does not know (or no frame open)
            if stack and kind not in ("elif", "elifdef", "elifndef", "else", "endif"):
                undecided_from_here(stack[-1])
                active = stack[-1]["parent"]
            continue
        if not active:
            for k in range(first, last + 1):
                keep[k] = False
            continue
        if kind == "define":
            d = _DEF_NAME.match(rest)
            if d:
                if d.group(2):
                    defs[d.group(1)] = None             # function-like: defined, no value
                else:
                    try:
                        defs[d.group(1)] = safe_eval(d.group(3)) if d.group(3).strip() else None
                    except (ValueError, SyntaxError):
                        defs[d.group(1)] = None         # defined (for defined()), its value not an integer here
                touch(d.group(1))
        elif kind == "undef" and rest.split():
            defs.pop(rest.split()[0], None)
            touch(rest.split()[0])
        elif kind in ("include", "include_next", "import"):
            for n in list(defs):
                touch(n)
            defs.clear()
    return "\n".join(line if keep[i] else "" for i, line in enumerate(phys))


_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(\([^)]*\))?(?:[ \t]+(.*?))?[ \t]*$")


def defines(text: str, name_re: str = r"\w+") -> dict[str, tuple[list[str] | None, str]]:
    """Every `#define` of the active text, read as the preprocessor reads it:
    {name: (parameters or None for an object-like macro, the replacement text)} — of a logical line (splices
    joined, each comment one space, so a comment inside a value is not its end), the last definition in force winning
    as it does in C (a redefinition replaces the earlier one), names matching `name_re` only. An empty replacement
    is ''. The two generators' readers (parse_defines; gen_rm_tables' object and function defines) read through this
    one function, so neither takes the first definition while the other takes the last. `#undef` is not honoured
    (as before: a definition stays read; the compiler check lists a name #undef'd after its definition as
    `undefined_after`), and a definition under an undecidable `#if`/`#else` reads as active_text leaves it (both
    branches kept, the later one winning)."""
    out: dict[str, tuple[list[str] | None, str]] = {}
    want = re.compile(rf"(?:{name_re})\Z")
    for content, _first, _last in logical_lines(active_text(text)):
        m = _DEFINE.match(content)
        if not m or not want.match(m.group(1)):
            continue
        params = [a.strip() for a in m.group(2)[1:-1].split(",")] if m.group(2) is not None else None
        out[m.group(1)] = (params, (m.group(3) or "").strip())
    return out


def parse_defines(path: Path, name_re: str = r"NV_\w+", unparsed: list[str] | None = None) -> dict[str, object]:
    """Object-like defines whose name matches name_re: 'hi:lo' -> (hi, lo); plain numbers -> int. Names whose value
    could not be evaluated (macros, names not known here) are appended to `unparsed` when given, so a generator can say
    what it dropped instead of dropping it silently. Branches the preprocessor skips are not read (active_text); a
    comment inside a value is a space and the last definition in force is the one read (`defines`)."""
    out: dict[str, object] = {}
    for name, (params, val) in defines(path.read_text(errors="replace"), name_re).items():
        if params is not None:                       # a function-like macro: not a value (as before)
            continue
        if not val:                                  # an empty macro (`#define NV_MMU_PTE /* ----G */`): no value to
            if unparsed is not None:                 # read; named, as the old reader named it, never dropped
                unparsed.append(name)
            continue
        # a range "A:B" where A and B are arithmetic expressions (may contain parentheses)
        depth = 0
        split = None
        for i, ch in enumerate(val):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == ":" and depth == 0:
                split = i
                break
        try:
            if split is not None:
                out[name] = (safe_eval(val[:split]), safe_eval(val[split + 1:]))
            else:
                out[name] = safe_eval(val)
        except (ValueError, SyntaxError):
            if unparsed is not None:
                unparsed.append(name)
            continue
    return out


