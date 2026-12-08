"""Read-only Dalvik Executable (DEX) reader.

Part of the APK inspection service: it decodes ``classes*.dex`` bytes that
``apk_inspector`` has already read into memory. It never loads, links, or runs
bytecode; it walks the instruction stream as data to recover

* string constants and the code location that loads them,
* method invocations (``invoke-*``) with the constant arguments that can be
  resolved by simple, local register tracking,
* static ``String`` field initial values.

Register tracking is deliberately simple (linear, per method, reset at the start
of each method) so results are evidence for review, not proofs of data flow.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Iterator

DEX_MAGIC_PREFIX = b"dex\n"
NO_INDEX = 0xFFFFFFFF
MAX_METHODS = 400_000
MAX_INSNS_PER_METHOD = 1_000_000

# Width of each opcode in 16-bit code units (Dalvik bytecode formats).
_W = [1] * 256
for _op, _w in {
    0x02: 2, 0x03: 3, 0x05: 2, 0x06: 3, 0x08: 2, 0x09: 3, 0x13: 2, 0x14: 3, 0x15: 2,
    0x16: 2, 0x17: 3, 0x18: 5, 0x19: 2, 0x1A: 2, 0x1B: 3, 0x1C: 2, 0x1F: 2, 0x20: 2,
    0x22: 2, 0x23: 2, 0x24: 3, 0x25: 3, 0x26: 3, 0x29: 2, 0x2A: 3, 0x2B: 3, 0x2C: 3,
    0xFA: 4, 0xFB: 4, 0xFC: 3, 0xFD: 3, 0xFE: 2, 0xFF: 2,
}.items():
    _W[_op] = _w
for _r, _w in (((0x2D, 0x3D), 2), ((0x44, 0x6D), 2), ((0x6E, 0x72), 3), ((0x74, 0x78), 3),
               ((0x90, 0xAF), 2), ((0xD0, 0xE2), 2)):
    for _op in range(_r[0], _r[1] + 1):
        _W[_op] = _w

INVOKE_KIND = set(range(0x6E, 0x73))      # invoke-virtual .. invoke-interface
INVOKE_RANGE = set(range(0x74, 0x79))
INVOKE_STATIC = {0x71, 0x77}
SGET_OBJECT = 0x62
SPUT_OBJECT = 0x69
IPUT_OBJECT = 0x5B
MOVE_RESULT_OBJECT = 0x0C
MOVE_RESULT = 0x0A


class DexError(ValueError):
    """Malformed or unsupported DEX data."""


@dataclass
class DexMethodRef:
    class_name: str     # dotted, e.g. javax.crypto.Cipher
    name: str
    descriptor: str     # (params)return in DEX form


@dataclass
class DexString:
    value: str
    class_name: str
    method: str
    field: str | None = None
    previous_string: str | None = None
    next_call: str | None = None
    origin: str = "dex_const"
    location: str = ""


@dataclass
class DexCall:
    api: str            # e.g. javax.crypto.Cipher.getInstance
    name: str           # e.g. Cipher.getInstance
    class_name: str     # caller class
    method: str         # caller method
    args: list[dict[str, Any]] = field(default_factory=list)
    location: str = ""


def _uleb(data: bytes, off: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if b < 0x80:
            return result, off
        shift += 7
        if shift > 35:
            raise DexError("Invalid ULEB128 value.")


def type_to_class(descriptor: str) -> str:
    """``Ljavax/crypto/Cipher;`` -> ``javax.crypto.Cipher``."""
    if descriptor.startswith("L") and descriptor.endswith(";"):
        return descriptor[1:-1].replace("/", ".")
    return descriptor


def simple_api(class_name: str, method: str) -> str:
    return f"{class_name.rsplit('.', 1)[-1].split('$')[-1]}.{method}"


class DexFile:
    def __init__(self, data: bytes, name: str = "classes.dex") -> None:
        if len(data) < 0x70 or not data.startswith(DEX_MAGIC_PREFIX):
            raise DexError(f"{name} is not a DEX file.")
        self.data = data
        self.name = name
        try:
            self._read_tables()
        except (struct.error, IndexError) as exc:
            raise DexError(f"{name} is malformed: {exc}") from exc

    # ---- tables ------------------------------------------------------------
    def _section(self, off: int) -> tuple[int, int]:
        return struct.unpack_from("<II", self.data, off)

    def _read_tables(self) -> None:
        d = self.data
        n_str, str_off = self._section(0x38)
        n_type, type_off = self._section(0x40)
        n_proto, proto_off = self._section(0x48)
        n_field, field_off = self._section(0x50)
        n_meth, meth_off = self._section(0x58)
        n_cls, cls_off = self._section(0x60)
        if n_meth > MAX_METHODS:
            raise DexError("DEX has too many methods to inspect safely.")
        for count, off, size in ((n_str, str_off, 4), (n_type, type_off, 4), (n_proto, proto_off, 12),
                                 (n_field, field_off, 8), (n_meth, meth_off, 8), (n_cls, cls_off, 32)):
            if count and off + count * size > len(d):
                raise DexError("DEX section is out of range.")
        self._string_offsets = struct.unpack_from(f"<{n_str}I", d, str_off) if n_str else ()
        self._strings: dict[int, str] = {}
        self.type_ids = struct.unpack_from(f"<{n_type}I", d, type_off) if n_type else ()
        self.proto_off, self.n_proto = proto_off, n_proto
        self.field_off, self.n_field = field_off, n_field
        self.meth_off, self.n_meth = meth_off, n_meth
        self.cls_off, self.n_cls = cls_off, n_cls

    def string(self, idx: int) -> str:
        if idx in self._strings:
            return self._strings[idx]
        if idx >= len(self._string_offsets):
            return ""
        off = self._string_offsets[idx]
        _, off = _uleb(self.data, off)
        end = self.data.index(b"\x00", off)
        raw = self.data[off:end]
        try:
            value = raw.decode("utf-8")
        except UnicodeDecodeError:  # MUTF-8 surrogates / embedded nulls
            value = raw.decode("utf-8", errors="replace")
        self._strings[idx] = value
        return value

    def type_name(self, idx: int) -> str:
        if idx >= len(self.type_ids):
            return ""
        return self.string(self.type_ids[idx])

    def method_ref(self, idx: int) -> DexMethodRef:
        if idx >= self.n_meth:
            return DexMethodRef("", "", "")
        cls_idx, proto_idx, name_idx = struct.unpack_from("<HHI", self.data, self.meth_off + idx * 8)
        return DexMethodRef(type_to_class(self.type_name(cls_idx)), self.string(name_idx),
                            self._proto(proto_idx))

    def _proto(self, idx: int) -> str:
        if idx >= self.n_proto:
            return ""
        _shorty, ret_idx, params_off = struct.unpack_from("<III", self.data, self.proto_off + idx * 12)
        params = []
        if params_off:
            (size,) = struct.unpack_from("<I", self.data, params_off)
            params = [self.type_name(t) for t in struct.unpack_from(f"<{size}H", self.data, params_off + 4)]
        return f"({''.join(params)}){self.type_name(ret_idx)}"

    def field_ref(self, idx: int) -> tuple[str, str, str]:
        if idx >= self.n_field:
            return "", "", ""
        cls_idx, type_idx, name_idx = struct.unpack_from("<HHI", self.data, self.field_off + idx * 8)
        return type_to_class(self.type_name(cls_idx)), self.type_name(type_idx), self.string(name_idx)

    # ---- classes -----------------------------------------------------------
    def classes(self) -> Iterator[tuple[str, int, int]]:
        """Yield (class_name, class_data_off, static_values_off)."""
        for i in range(self.n_cls):
            (cls_idx, _flags, _sup, _ifaces, _src, _ann, data_off, static_off) = struct.unpack_from(
                "<IIIIIIII", self.data, self.cls_off + i * 32)
            yield type_to_class(self.type_name(cls_idx)), data_off, static_off

    def _class_data(self, off: int) -> tuple[list[int], list[tuple[int, int]]]:
        """Return (static field idxs, [(method_idx, code_off), ...])."""
        d = self.data
        sf, off = _uleb(d, off)
        inf, off = _uleb(d, off)
        dm, off = _uleb(d, off)
        vm, off = _uleb(d, off)
        statics: list[int] = []
        idx = 0
        for _ in range(sf):
            diff, off = _uleb(d, off)
            _, off = _uleb(d, off)
            idx += diff
            statics.append(idx)
        for _ in range(inf):
            _, off = _uleb(d, off)
            _, off = _uleb(d, off)
        methods: list[tuple[int, int]] = []
        for count in (dm, vm):
            idx = 0
            for _ in range(count):
                diff, off = _uleb(d, off)
                _, off = _uleb(d, off)
                code_off, off = _uleb(d, off)
                idx += diff
                methods.append((idx, code_off))
        return statics, methods

    def _static_values(self, off: int, count_limit: int) -> list[Any]:
        """Decode an encoded_array; only strings are kept, other values become None."""
        d = self.data
        size, off = _uleb(d, off)
        out: list[Any] = []
        for _ in range(min(size, count_limit)):
            header = d[off]
            off += 1
            vtype, varg = header & 0x1F, header >> 5
            if vtype == 0x17:  # VALUE_STRING
                n = varg + 1
                idx = int.from_bytes(d[off:off + n], "little")
                off += n
                out.append(self.string(idx))
            elif vtype in (0x1C, 0x1D):  # array / annotation: stop, too complex for this purpose
                break
            elif vtype in (0x1E, 0x1F):  # null / boolean carry no payload
                out.append(None)
            else:
                off += varg + 1
                out.append(None)
        return out

    # ---- evidence extraction --------------------------------------------------
    def collect_evidence(self, watched_prefixes: tuple[str, ...], max_strings: int, max_calls: int,
                min_string_len: int = 4) -> tuple[list[DexString], list[DexCall], bool]:
        """Walk every method once. Returns (strings, calls, truncated)."""
        strings: list[DexString] = []
        calls: list[DexCall] = []
        static_strings: dict[tuple[str, str], str] = {}
        truncated = False
        class_entries = list(self.classes())
        # First pass: static String initial values (needed for sget-object resolution).
        for cls, data_off, static_off in class_entries:
            if not data_off or not static_off:
                continue
            statics, _ = self._class_data(data_off)
            for fidx, value in zip(statics, self._static_values(static_off, len(statics))):
                if isinstance(value, str):
                    _fc, _ft, fname = self.field_ref(fidx)
                    static_strings[(cls, fname)] = value
                    if len(value) >= min_string_len and len(strings) < max_strings:
                        strings.append(DexString(value, cls, "<clinit>", field=fname, origin="dex_static",
                                                 location=f"{self.name}:{cls}.{fname}"))
        for cls, data_off, _static_off in class_entries:
            if not data_off:
                continue
            _, methods = self._class_data(data_off)
            for midx, code_off in methods:
                if not code_off:
                    continue
                mname = self.method_ref(midx).name
                t = self._walk_method(cls, mname, code_off, watched_prefixes, static_strings,
                                      strings, calls, max_strings, max_calls, min_string_len)
                truncated = truncated or t
        return strings, calls, truncated

    def _walk_method(self, cls: str, mname: str, code_off: int, watched: tuple[str, ...],
                     static_strings: dict, strings: list[DexString], calls: list[DexCall],
                     max_strings: int, max_calls: int, min_len: int) -> bool:
        d = self.data
        insns_size = struct.unpack_from("<I", d, code_off + 12)[0]
        if insns_size > MAX_INSNS_PER_METHOD:
            return True
        base = code_off + 16
        end = base + insns_size * 2
        if end > len(d):
            raise DexError("Code item is out of range.")
        regs: dict[int, dict[str, Any]] = {}
        pending_result: dict[str, Any] | None = None
        last_string: str | None = None
        recent: list[DexString] = []   # strings awaiting field/next-call context
        truncated = False
        pc = base
        while pc < end:
            unit = d[pc] | (d[pc + 1] << 8)
            op = unit & 0xFF
            if op == 0x00 and unit != 0:  # payload pseudo-instructions
                ident = unit
                if ident == 0x0100:
                    size = d[pc + 2] | (d[pc + 3] << 8)
                    width = 4 + size * 2
                elif ident == 0x0200:
                    size = d[pc + 2] | (d[pc + 3] << 8)
                    width = 2 + size * 4
                elif ident == 0x0300:
                    ew = d[pc + 2] | (d[pc + 3] << 8)
                    size = struct.unpack_from("<I", d, pc + 4)[0]
                    width = 4 + (size * ew + 1) // 2
                else:
                    width = 1
                pc += width * 2
                continue
            width = _W[op]
            a = d[pc + 1]
            if op in (0x1A, 0x1B):  # const-string(/jumbo)
                sidx = (d[pc + 2] | (d[pc + 3] << 8)) if op == 0x1A else struct.unpack_from("<I", d, pc + 2)[0]
                value = self.string(sidx)
                regs[a] = {"kind": "string", "value": value}
                if len(value) >= min_len:
                    if len(strings) < max_strings:
                        s = DexString(value, cls, mname, previous_string=last_string,
                                      location=f"{self.name}:{cls}.{mname}@{(pc - base) // 2:#x}")
                        strings.append(s)
                        recent = (recent + [s])[-3:]
                    else:
                        truncated = True
                last_string = value
            elif op == 0x12:  # const/4 vA, #+B
                v = (d[pc + 1] >> 4)
                regs[d[pc + 1] & 0x0F] = {"kind": "int", "value": v - 16 if v > 7 else v}
            elif op in (0x13, 0x15):  # const/16, const/high16
                v = struct.unpack_from("<h", d, pc + 2)[0]
                regs[a] = {"kind": "int", "value": v << 16 if op == 0x15 else v}
            elif op == 0x14:
                regs[a] = {"kind": "int", "value": struct.unpack_from("<i", d, pc + 2)[0]}
            elif op == 0x23:  # new-array vA, vB, type
                size_reg = d[pc + 1] >> 4
                size = regs.get(size_reg, {}).get("value") if regs.get(size_reg, {}).get("kind") == "int" else None
                regs[d[pc + 1] & 0x0F] = {"kind": "bytes_literal", "source": "zero_array", "length": size}
            elif op == 0x26:  # fill-array-data vAA, +BBBBBBBB
                if a in regs and regs[a].get("kind") == "bytes_literal":
                    regs[a] = {**regs[a], "source": "array_literal"}
            elif op == SGET_OBJECT:
                fcls, ftype, fname = self.field_ref(d[pc + 2] | (d[pc + 3] << 8))
                if (fcls, fname) in static_strings:
                    regs[a] = {"kind": "string", "value": static_strings[(fcls, fname)], "field": fname}
                else:
                    regs[a] = {"kind": "field", "name": fname, "type": ftype}
            elif op in (SPUT_OBJECT, IPUT_OBJECT):
                fidx = d[pc + 2] | (d[pc + 3] << 8)
                src = (d[pc + 1] & 0x0F) if op == IPUT_OBJECT else a
                fname = self.field_ref(fidx)[2]
                if regs.get(src, {}).get("kind") == "string":
                    for s in reversed(recent):
                        if s.value == regs[src]["value"] and s.field is None:
                            s.field = fname
                            break
            elif op in (MOVE_RESULT_OBJECT, MOVE_RESULT):
                regs[a] = pending_result or {"kind": "unknown"}
                pending_result = None
            elif op in INVOKE_KIND or op in INVOKE_RANGE:
                midx = d[pc + 2] | (d[pc + 3] << 8)
                ref = self.method_ref(midx)
                if op in INVOKE_KIND:
                    count = d[pc + 1] >> 4
                    w = d[pc + 4] | (d[pc + 5] << 8)
                    arg_regs = [w & 0xF, (w >> 4) & 0xF, (w >> 8) & 0xF, (w >> 12) & 0xF, d[pc + 1] & 0xF][:count]
                else:
                    first = d[pc + 4] | (d[pc + 5] << 8)
                    arg_regs = list(range(first, first + a))
                values = [regs.get(r, {"kind": "unknown"}) for r in arg_regs]
                api_args = values if op in INVOKE_STATIC else values[1:]
                for s in recent:
                    if s.next_call is None:
                        s.next_call = ref.name
                recent = []
                pending_result = None
                if ref.class_name == "java.lang.String" and ref.name == "getBytes" and values and \
                        values[0].get("kind") == "string":
                    pending_result = {"kind": "bytes_literal", "source": "string", "length": len(values[0]["value"])}
                elif ref.name == "toCharArray" and values and values[0].get("kind") == "string":
                    pending_result = {"kind": "string", "value": values[0]["value"]}
                if ref.class_name.startswith(watched):
                    if len(calls) < max_calls:
                        calls.append(DexCall(
                            api=f"{ref.class_name}.{ref.name}", name=simple_api(ref.class_name, ref.name),
                            class_name=cls, method=mname,
                            args=[_render(v) for v in api_args],
                            location=f"{self.name}:{cls}.{mname}@{(pc - base) // 2:#x}"))
                    else:
                        truncated = True
            elif 0x01 <= op <= 0x09:  # moves: copy register knowledge
                if op in (0x01, 0x04, 0x07):
                    dst, src = d[pc + 1] & 0x0F, d[pc + 1] >> 4
                elif op in (0x03, 0x06, 0x09):
                    dst, src = struct.unpack_from("<HH", d, pc + 2)
                else:
                    dst, src = a, d[pc + 2] | (d[pc + 3] << 8)
                if src in regs:
                    regs[dst] = regs[src]
            elif op in (0x28, 0x29, 0x2A) or 0x32 <= op <= 0x3D or op in (0x2B, 0x2C):
                pass  # branches: linear approximation, keep knowledge
            elif op in (0x22, 0x1C, 0x1F, 0x20, 0x21) or 0x44 <= op <= 0x61 or 0x7B <= op <= 0xE2:
                # instructions writing vA: invalidate what we knew about it
                dst = (d[pc + 1] & 0x0F) if (0x7B <= op <= 0x8F or 0xB0 <= op <= 0xCF or op in (0x20, 0x21)
                                             or 0x52 <= op <= 0x58 or 0xD0 <= op <= 0xD7) else a
                if not (0x4B <= op <= 0x51 or 0x59 <= op <= 0x5F):  # aput/iput read vA, do not write
                    regs.pop(dst, None)
            pc += width * 2
        return truncated


def _render(v: dict[str, Any]) -> dict[str, Any]:
    kind = v.get("kind", "unknown")
    if kind == "string":
        out = {"kind": "string", "value": v["value"]}
        if v.get("field"):
            out["field"] = v["field"]
        return out
    if kind == "int":
        return {"kind": "int", "value": v["value"]}
    if kind == "bytes_literal":
        return {"kind": "bytes_literal", "source": v.get("source"), "length": v.get("length")}
    if kind == "field":
        return {"kind": "field", "name": v.get("name")}
    return {"kind": "unknown"}
