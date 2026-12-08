"""Read-only extraction of code evidence from text: Java/Kotlin source, smali, and
configuration/text files (properties, JSON, XML, YAML).

Produces the same normalised records as the DEX reader so the analysis rules do
not care where evidence came from. Comments are removed before analysis, so a
word in a comment is never treated as code. Nothing is compiled or executed.
"""
from __future__ import annotations

import re
from typing import Any

MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_ITEMS = 20_000
MIN_STRING_LEN = 4

_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_NUMBER = re.compile(r"-?(?:0[xX][0-9a-fA-F]+|\d+)[lL]?")
_METHOD_DECL = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|synchronized|abstract|native|override|open|"
    r"internal|suspend|inline|operator)\s+)*(?:fun\s+(?:<[^>]*>\s*)?([A-Za-z_]\w*)|"
    r"[\w<>\[\],.? ]+\s+([A-Za-z_]\w*))\s*\((?:[^;]*$|[^)]*\)\s*(?::\s*[\w<>?,. ]+)?\s*(?:throws\s+[\w.,\s]+)?\{)")
_CLASS_DECL = re.compile(r"\b(?:class|object|interface|enum)\s+([A-Za-z_]\w*)")
_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)")
_NOT_METHODS = {"if", "for", "while", "switch", "catch", "return", "new", "synchronized", "when", "else"}


def decode_text(data: bytes) -> str | None:
    """Decode bytes as text; return None for binary content."""
    if b"\x00" in data[:4096]:
        return None
    for enc in ("utf-8", "utf-16"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


# ---- lexical scanning --------------------------------------------------------
def tokenize(text: str) -> list[tuple[str, str, int]]:
    """Tokens as (kind, value, line). Kinds: str, ident, num, punct. Comments dropped."""
    tokens: list[tuple[str, str, int]] = []
    i, n, line = 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif text.startswith("//", i) or (c == "#" and _line_start(text, i)):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            line += text.count("\n", i, j)
            i = j
        elif text.startswith('"""', i):
            j = text.find('"""', i + 3)
            j = n if j < 0 else j
            tokens.append(("str", text[i + 3:j], line))
            line += text.count("\n", i, j)
            i = j + 3
        elif c in "\"'":
            j = i + 1
            buf = []
            while j < n and text[j] != c and text[j] != "\n":
                if text[j] == "\\" and j + 1 < n:
                    buf.append(_unescape(text[j + 1]))
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            tokens.append(("str" if c == '"' or len(buf) != 1 else "char", "".join(buf), line))
            i = j + 1
        elif c.isalpha() or c in "_$":
            m = _IDENT.match(text, i)
            tokens.append(("ident", m.group(0), line))
            i = m.end()
        elif c.isdigit() or (c == "-" and i + 1 < n and text[i + 1].isdigit() and tokens and
                             tokens[-1][1] in "(,=["):
            m = _NUMBER.match(text, i)
            if m is None:
                i += 1
                continue
            tokens.append(("num", m.group(0), line))
            i = m.end()
        else:
            tokens.append(("punct", c, line))
            i += 1
    return tokens


def _line_start(text: str, i: int) -> bool:
    j = text.rfind("\n", 0, i)
    return text[j + 1:i].strip() == ""


def _unescape(ch: str) -> str:
    return {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(ch, ch)


def _parse_int(s: str) -> int | None:
    try:
        s = s.rstrip("lL")
        return int(s, 16) if s.lower().startswith(("0x", "-0x")) else int(s)
    except ValueError:
        return None


# ---- Java / Kotlin ------------------------------------------------------------
def extract_java_like(text: str, filename: str) -> dict[str, Any]:
    tokens = tokenize(text)
    lines = text.splitlines()
    package = next((m.group(1) for ln in lines[:50] if (m := _PACKAGE.match(ln))), "")
    method_at_line: dict[int, str] = {}
    current = "<init>"
    for no, ln in enumerate(lines, 1):
        m = _METHOD_DECL.match(ln)
        if m:
            name = m.group(1) or m.group(2)
            if name and name not in _NOT_METHODS:
                current = name
        method_at_line[no] = current
    classes = [m.group(1) for m in _CLASS_DECL.finditer(text)]
    default_class = ((package + ".") if package else "") + (classes[0] if classes else filename.rsplit(".", 1)[0])

    def class_at(_line: int) -> str:
        return default_class

    constants: dict[str, str] = {}
    strings: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []

    # constants and string context
    for k, (kind, value, line) in enumerate(tokens):
        if kind != "str":
            continue
        name = None
        j = k - 1
        if j >= 0 and tokens[j][1] in ("=", ":"):
            if j - 1 >= 0 and tokens[j - 1][0] == "ident":
                name = tokens[j - 1][1]
        if name and tokens[k + 1:k + 2] and tokens[k + 1][1] in (";", ",", ")", "\n", "}") or (name and k + 1 >= len(tokens)):
            constants.setdefault(name, value)
        prev_str = next((tokens[x][1] for x in range(k - 1, max(k - 6, -1), -1) if tokens[x][0] == "str"), None)
        next_call = _enclosing_call(tokens, k)
        if len(value) >= MIN_STRING_LEN and len(strings) < MAX_ITEMS:
            strings.append({"value": value, "class_name": class_at(line), "method": method_at_line.get(line, ""),
                            "field": name, "previous_string": prev_str, "next_call": next_call,
                            "origin": "source", "location": f"{filename}:{line}"})

    # calls: Receiver.method( ... ) and new Type( ... )
    for k, (kind, value, line) in enumerate(tokens):
        if kind != "ident" or k + 1 >= len(tokens) or tokens[k + 1][1] != "(":
            continue
        if value in _NOT_METHODS:
            continue
        receiver = None
        method_name = value
        if k >= 1 and tokens[k - 1][1] == "new":
            receiver, method_name = value, "<init>"
        elif k >= 2 and tokens[k - 1][1] == "." and tokens[k - 2][0] == "ident":
            receiver = tokens[k - 2][1]
        elif k >= 1 and tokens[k - 1][1] == ".":
            receiver = "?"
        if receiver is None:
            continue
        args = _call_args(tokens, k + 1, constants)
        cls = receiver if receiver[:1].isupper() else "?"
        if len(calls) < MAX_ITEMS:
            calls.append({"api": f"{cls}.{method_name}", "name": f"{cls}.{method_name}",
                          "method_name": method_name, "receiver": receiver,
                          "class_name": class_at(line), "method": method_at_line.get(line, ""),
                          "args": args, "location": f"{filename}:{line}"})

    # Kotlin property setters: x.javaScriptEnabled = true  ->  ?.setJavaScriptEnabled(true)
    for k in range(2, len(tokens) - 2):
        if (tokens[k][0] == "ident" and tokens[k - 1][1] == "." and tokens[k + 1][1] == "="
                and tokens[k + 2][1] != "=" and tokens[k][1][:1].islower()):
            arg = _literal(tokens[k + 2], constants)
            if arg["kind"] == "unknown":
                continue
            setter = "set" + tokens[k][1][0].upper() + tokens[k][1][1:]
            line = tokens[k][2]
            calls.append({"api": f"?.{setter}", "name": f"?.{setter}", "method_name": setter,
                          "receiver": tokens[k - 2][1] if tokens[k - 2][0] == "ident" else "?",
                          "class_name": class_at(line), "method": method_at_line.get(line, ""),
                          "args": [arg], "location": f"{filename}:{line}", "syntax": "property"})
    return {"strings": strings, "calls": calls, "key_values": []}


def _enclosing_call(tokens, k: int) -> str | None:
    depth = 0
    for x in range(k - 1, max(k - 40, -1), -1):
        t = tokens[x][1]
        if t == ")":
            depth += 1
        elif t == "(":
            if depth == 0:
                return tokens[x - 1][1] if x >= 1 and tokens[x - 1][0] == "ident" else None
            depth -= 1
        elif t in (";", "{", "}"):
            return None
    return None


def _call_args(tokens, open_idx: int, constants: dict[str, str]) -> list[dict[str, Any]]:
    """Split the argument list starting at tokens[open_idx] == '(' into rendered values."""
    depth = 0
    groups: list[list] = [[]]
    for x in range(open_idx, min(open_idx + 200, len(tokens))):
        t = tokens[x]
        if t[1] == "(":
            depth += 1
            if depth == 1:
                continue
        elif t[1] == ")":
            depth -= 1
            if depth == 0:
                break
        if depth == 1 and t[1] == ",":
            groups.append([])
            continue
        groups[-1].append(t)
    if groups == [[]]:
        return []
    return [_expression(g, constants) for g in groups]


def _literal(tok, constants) -> dict[str, Any]:
    kind, value, _ = tok
    if kind == "str":
        return {"kind": "string", "value": value}
    if kind == "num":
        v = _parse_int(value)
        return {"kind": "int", "value": v} if v is not None else {"kind": "unknown"}
    if kind == "ident" and value in ("true", "false"):
        return {"kind": "int", "value": 1 if value == "true" else 0}
    if kind == "ident" and value in constants:
        return {"kind": "string", "value": constants[value], "field": value}
    return {"kind": "unknown"}


def _expression(group, constants) -> dict[str, Any]:
    vals = [t[1] for t in group]
    if len(group) == 1:
        return _literal(group[0], constants)
    # "literal".getBytes(...) / CONST.getBytes(...)
    if len(group) >= 3 and vals[1] == "." and vals[2] in ("getBytes", "toByteArray", "encodeToByteArray"):
        base = _literal(group[0], constants)
        if base["kind"] == "string":
            return {"kind": "bytes_literal", "source": "string", "length": len(base["value"])}
    # new byte[]{...} / new byte[16] / byteArrayOf(...)
    if vals[:2] == ["new", "byte"]:
        if "{" in vals:
            return {"kind": "bytes_literal", "source": "array_literal", "length": vals.count(",") + 1}
        size = next((_parse_int(v) for v in vals if _NUMBER.fullmatch(v)), None)
        return {"kind": "bytes_literal", "source": "zero_array", "length": size}
    if vals and vals[0] in ("byteArrayOf",):
        return {"kind": "bytes_literal", "source": "array_literal", "length": vals.count(",") + 1}
    if vals and vals[0] == "ByteArray" and len(vals) >= 3:
        return {"kind": "bytes_literal", "source": "zero_array", "length": _parse_int(vals[2])}
    if vals and vals[0] in ("Base64", "android") and "decode" in vals:
        s = next((t for t in group if t[0] == "str"), None)
        if s:
            return {"kind": "bytes_literal", "source": "base64_string", "length": len(s[1])}
    return {"kind": "unknown"}


# ---- smali ------------------------------------------------------------------------
_SMALI_CLASS = re.compile(r"^\.class\b.*\s(L[^;]+;)")
_SMALI_METHOD = re.compile(r"^\.method\b.*\s([\w$<>-]+)\(")
_SMALI_CONST_STR = re.compile(r'^const-string(?:/jumbo)?\s+(\w+),\s*"((?:[^"\\]|\\.)*)"')
_SMALI_CONST = re.compile(r"^const(?:/4|/16|/high16)?\s+(\w+),\s*(-?0x[0-9a-fA-F]+|-?\d+)")
_SMALI_INVOKE = re.compile(r"^invoke-(\w+)(?:/range)?\s+\{([^}]*)\},\s*(L[^;]+;)->([\w$<>-]+)\(")
_SMALI_FIELD = re.compile(r"^[si]put-object\s+(\w+),.*->([\w$]+):")
_SMALI_STATIC_FIELD = re.compile(r'^\.field\b.*\s([\w$]+):Ljava/lang/String;\s*=\s*"((?:[^"\\]|\\.)*)"')


def extract_smali(text: str, filename: str) -> dict[str, Any]:
    strings: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    cls, method = filename, ""
    regs: dict[str, dict[str, Any]] = {}
    last_str: str | None = None
    recent: list[dict[str, Any]] = []
    for no, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        if m := _SMALI_CLASS.match(ln):
            cls = m.group(1)[1:-1].replace("/", ".")
        elif m := _SMALI_STATIC_FIELD.match(ln):
            value = bytes(m.group(2), "utf-8").decode("unicode_escape", errors="replace")
            strings.append({"value": value, "class_name": cls, "method": "<clinit>", "field": m.group(1),
                            "previous_string": None, "next_call": None, "origin": "smali",
                            "location": f"{filename}:{no}"})
        elif m := _SMALI_METHOD.match(ln):
            method, regs, last_str, recent = m.group(1), {}, None, []
        elif m := _SMALI_CONST_STR.match(ln):
            value = bytes(m.group(2), "utf-8").decode("unicode_escape", errors="replace")
            regs[m.group(1)] = {"kind": "string", "value": value}
            if len(value) >= MIN_STRING_LEN:
                rec = {"value": value, "class_name": cls, "method": method, "field": None,
                       "previous_string": last_str, "next_call": None, "origin": "smali",
                       "location": f"{filename}:{no}"}
                strings.append(rec)
                recent = (recent + [rec])[-3:]
            last_str = value
        elif m := _SMALI_CONST.match(ln):
            regs[m.group(1)] = {"kind": "int", "value": _parse_int(m.group(2))}
        elif m := _SMALI_FIELD.match(ln):
            for rec in reversed(recent):
                if regs.get(m.group(1), {}).get("value") == rec["value"] and rec["field"] is None:
                    rec["field"] = m.group(2)
                    break
        elif m := _SMALI_INVOKE.match(ln):
            kind, reglist, owner, name = m.groups()
            owner_cls = owner[1:-1].replace("/", ".")
            if ".." in reglist:
                a, b = [r.strip() for r in reglist.split("..")]
                rnames = [f"{a[0]}{i}" for i in range(int(a[1:]), int(b[1:]) + 1)]
            else:
                rnames = [r.strip() for r in reglist.split(",") if r.strip()]
            vals = [regs.get(r, {"kind": "unknown"}) for r in rnames]
            args = vals if kind == "static" else vals[1:]
            for rec in recent:
                if rec["next_call"] is None:
                    rec["next_call"] = name
            recent = []
            simple = owner_cls.rsplit(".", 1)[-1].split("$")[-1]
            calls.append({"api": f"{owner_cls}.{name}", "name": f"{simple}.{name}", "method_name": name,
                          "receiver": simple, "class_name": cls, "method": method,
                          "args": [dict(v) for v in args], "location": f"{filename}:{no}"})
    return {"strings": strings[:MAX_ITEMS], "calls": calls[:MAX_ITEMS], "key_values": []}


# ---- configuration / text files ----------------------------------------------------
_KV_PATTERNS = [
    re.compile(r'<string\s+name="([^"]+)"[^>]*>([^<]*)</string>'),
    re.compile(r'"([\w.\-]{2,64})"\s*:\s*"([^"]*)"'),
    re.compile(r"""\b([\w.\-]{2,64})\s*=\s*["']([^"'\n]*)["']"""),
    re.compile(r"^\s*([\w.\-]{2,64})\s*[=:]\s*([^\s\"'#][^\n#]*?)\s*$"),
]


def extract_key_values(text: str, filename: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for no, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            continue
        seen = set()
        for pat in _KV_PATTERNS:
            for m in pat.finditer(line):
                key, value = m.group(1), m.group(2).strip()
                if (key, value) in seen or not value:
                    continue
                seen.add((key, value))
                out.append({"key": key, "value": value, "location": f"{filename}:{no}", "origin": "text"})
                if len(out) >= MAX_ITEMS:
                    return out
    return out


def extract_text_file(data: bytes, filename: str) -> dict[str, Any] | None:
    text = decode_text(data[:MAX_TEXT_BYTES])
    if text is None:
        return None
    lower = filename.lower()
    if lower.endswith((".java", ".kt", ".kts", ".js")):
        result = extract_java_like(text, filename)
    elif lower.endswith(".smali"):
        result = extract_smali(text, filename)
    else:
        result = {"strings": [], "calls": [], "key_values": []}
    result["key_values"] = extract_key_values(text, filename) if not lower.endswith(".smali") else []
    return result
