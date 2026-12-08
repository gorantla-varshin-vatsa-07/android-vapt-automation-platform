"""Pure-Python, read-only parsers for Android binary resources.

* ``parse_axml`` decodes the compiled binary XML used for AndroidManifest.xml.
* ``ResourceTable`` resolves simple string resources from resources.arsc.

Both operate on bytes in memory. Nothing is executed, written, or extracted.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

# Chunk types
RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201

# Res_value data types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

UTF8_FLAG = 0x100
NO_INDEX = 0xFFFFFFFF
MAX_ELEMENTS = 200_000
MAX_DEPTH = 256

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Framework attribute resource ids, used when attribute names are stripped/obfuscated.
ANDROID_ATTR_IDS: dict[int, str] = {
    0x01010000: "theme",
    0x01010001: "label",
    0x01010002: "icon",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010018: "authorities",
    0x0101001B: "grantUriPermissions",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
    0x01010280: "allowBackup",
    0x01010473: "fullBackupContent",
    0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
    0x01010572: "compileSdkVersion",
    0x01010573: "compileSdkVersionCodename",
}


class BinaryXmlError(ValueError):
    """Raised when binary XML or a resource table cannot be decoded."""


@dataclass
class XmlElement:
    tag: str
    attrs: dict[str, Any] = field(default_factory=dict)
    children: list["XmlElement"] = field(default_factory=list)
    text: str = ""

    def iter(self, tag: str | None = None):
        if tag is None or self.tag == tag:
            yield self
        for child in self.children:
            yield from child.iter(tag)

    def find_all(self, tag: str) -> list["XmlElement"]:
        """Direct children with the given tag."""
        return [c for c in self.children if c.tag == tag]

    def find(self, tag: str) -> "XmlElement | None":
        for c in self.children:
            if c.tag == tag:
                return c
        return None


@dataclass(frozen=True)
class Reference:
    """An unresolved resource reference such as @0x7f0f001c."""
    resource_id: int

    def __str__(self) -> str:
        return f"@0x{self.resource_id:08x}"


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _chunk_header(data: bytes, off: int) -> tuple[int, int, int]:
    if off + 8 > len(data):
        raise BinaryXmlError("Truncated chunk header.")
    ctype, header_size, size = struct.unpack_from("<HHI", data, off)
    if header_size < 8 or size < header_size or off + size > len(data):
        raise BinaryXmlError(f"Invalid chunk at offset {off}.")
    return ctype, header_size, size


def parse_string_pool(data: bytes, off: int) -> list[str]:
    ctype, header_size, size = _chunk_header(data, off)
    if ctype != RES_STRING_POOL_TYPE:
        raise BinaryXmlError("Expected a string pool.")
    count, _styles, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, off + 8)
    if count > (size // 4):
        raise BinaryXmlError("String pool count is out of range.")
    utf8 = bool(flags & UTF8_FLAG)
    end = off + size
    base = off + strings_start
    strings: list[str] = []
    for i in range(count):
        pos = base + _u32(data, off + header_size + i * 4)
        if pos >= end:
            raise BinaryXmlError("String offset is out of range.")
        try:
            if utf8:
                # utf-16 length (skipped), then utf-8 byte length; each 1 or 2 bytes.
                pos += 2 if data[pos] & 0x80 else 1
                length = data[pos]
                if length & 0x80:
                    length = ((length & 0x7F) << 8) | data[pos + 1]
                    pos += 2
                else:
                    pos += 1
                raw = data[pos:pos + length]
                strings.append(raw.decode("utf-8", errors="replace"))
            else:
                length = _u16(data, pos)
                pos += 2
                if length & 0x8000:
                    length = ((length & 0x7FFF) << 16) | _u16(data, pos)
                    pos += 2
                raw = data[pos:pos + length * 2]
                strings.append(raw.decode("utf-16-le", errors="replace"))
        except (IndexError, struct.error) as exc:
            raise BinaryXmlError("Malformed string pool entry.") from exc
    return strings


def _typed_value(data_type: int, value: int, raw_index: int, strings: list[str]) -> Any:
    if data_type == TYPE_STRING:
        return strings[value] if value < len(strings) else None
    if data_type == TYPE_INT_BOOLEAN:
        return value != 0
    if data_type in (TYPE_INT_DEC, TYPE_INT_HEX):
        return struct.unpack("<i", struct.pack("<I", value))[0]
    if data_type in (TYPE_REFERENCE, TYPE_ATTRIBUTE):
        return Reference(value)
    if data_type == TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", value))[0]
    if data_type == TYPE_NULL:
        return None
    if raw_index != NO_INDEX and raw_index < len(strings):
        return strings[raw_index]
    return value


def parse_axml(data: bytes) -> XmlElement:
    """Decode Android binary XML into an element tree. Raises BinaryXmlError."""
    try:
        return _parse_axml(data)
    except BinaryXmlError:
        raise
    except (struct.error, IndexError, UnicodeError) as exc:
        raise BinaryXmlError(f"Malformed binary XML: {exc}") from exc


def _parse_axml(data: bytes) -> XmlElement:
    ctype, header_size, size = _chunk_header(data, 0)
    if ctype != RES_XML_TYPE:
        raise BinaryXmlError("Not an Android binary XML document.")
    strings: list[str] = []
    resource_ids: list[int] = []
    root: XmlElement | None = None
    stack: list[XmlElement] = []
    elements = 0
    off = header_size
    while off < size:
        ctype, chunk_header, chunk_size = _chunk_header(data, off)
        if ctype == RES_STRING_POOL_TYPE:
            strings = parse_string_pool(data, off)
        elif ctype == RES_XML_RESOURCE_MAP_TYPE:
            n = (chunk_size - chunk_header) // 4
            resource_ids = list(struct.unpack_from(f"<{n}I", data, off + chunk_header))
        elif ctype == RES_XML_START_ELEMENT_TYPE:
            elements += 1
            if elements > MAX_ELEMENTS or len(stack) >= MAX_DEPTH:
                raise BinaryXmlError("Binary XML exceeds safety limits.")
            ext = off + chunk_header
            _ns, name_idx, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", data, ext)
            if attr_size < 20:
                raise BinaryXmlError("Invalid attribute size.")
            element = XmlElement(tag=_string(strings, name_idx))
            for i in range(attr_count):
                a = ext + attr_start + i * attr_size
                if a + 20 > off + chunk_size:
                    raise BinaryXmlError("Attribute is out of range.")
                _ans, aname, raw, _vsize, _res0, dtype, value = struct.unpack_from("<IIIHBBI", data, a)
                key = _string(strings, aname)
                if not key and aname < len(resource_ids):
                    # Name stripped/obfuscated: fall back to the framework resource id.
                    key = ANDROID_ATTR_IDS.get(resource_ids[aname], "")
                if not key:
                    key = f"attr_{aname}"
                element.attrs[key] = _typed_value(dtype, value, raw, strings)
            if stack:
                stack[-1].children.append(element)
            elif root is None:
                root = element
            else:
                raise BinaryXmlError("Multiple root elements.")
            stack.append(element)
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if not stack:
                raise BinaryXmlError("Unbalanced end element.")
            stack.pop()
        elif ctype == RES_XML_CDATA_TYPE and stack:
            data_idx = _u32(data, off + chunk_header)
            stack[-1].text += _string(strings, data_idx)
        # namespaces carry nothing we need
        off += chunk_size
    if root is None:
        raise BinaryXmlError("Binary XML contains no elements.")
    return root


def _string(strings: list[str], idx: int) -> str:
    if idx == NO_INDEX or idx >= len(strings):
        return ""
    return strings[idx]


class ResourceTable:
    """Minimal resources.arsc reader that resolves string and value references."""

    def __init__(self, data: bytes) -> None:
        self.strings: list[str] = []
        # (package_id, type_id) -> list of (is_default_config, {entry_index: (dtype, data, key_index)})
        self._types: dict[tuple[int, int], list[tuple[bool, dict[int, tuple[int, int, int]]]]] = {}
        # package_id -> (type names, key names)
        self._names: dict[int, tuple[list[str], list[str]]] = {}
        try:
            self._parse(data)
        except BinaryXmlError:
            raise
        except (struct.error, IndexError) as exc:
            raise BinaryXmlError(f"Malformed resource table: {exc}") from exc

    def _parse(self, data: bytes) -> None:
        ctype, header_size, size = _chunk_header(data, 0)
        if ctype != RES_TABLE_TYPE:
            raise BinaryXmlError("Not a resource table.")
        off = header_size
        while off < size:
            ctype, chunk_header, chunk_size = _chunk_header(data, off)
            if ctype == RES_STRING_POOL_TYPE and not self.strings:
                self.strings = parse_string_pool(data, off)
            elif ctype == RES_TABLE_PACKAGE_TYPE:
                self._parse_package(data, off, chunk_header, chunk_size)
            off += chunk_size

    def _parse_package(self, data: bytes, start: int, header: int, size: int) -> None:
        package_id = _u32(data, start + 8)
        type_names: list[str] = []
        key_names: list[str] = []
        if header >= 284:
            type_strings_off = _u32(data, start + 268)
            key_strings_off = _u32(data, start + 276)
            try:
                if type_strings_off:
                    type_names = parse_string_pool(data, start + type_strings_off)
                if key_strings_off:
                    key_names = parse_string_pool(data, start + key_strings_off)
            except BinaryXmlError:
                type_names, key_names = [], []
        self._names[package_id] = (type_names, key_names)
        off = start + header
        end = start + size
        while off < end:
            ctype, chunk_header, chunk_size = _chunk_header(data, off)
            if ctype == RES_TABLE_TYPE_TYPE:
                self._parse_type(data, off, chunk_header, package_id)
            off += chunk_size

    def _parse_type(self, data: bytes, start: int, header: int, package_id: int) -> None:
        type_id = data[start + 8]
        flags = data[start + 9]
        entry_count = _u32(data, start + 12)
        entries_start = _u32(data, start + 16)
        config_off = start + 20
        config_size = _u32(data, config_off)
        config = data[config_off + 4:config_off + max(config_size, 4)]
        is_default = not any(config)
        entries: dict[int, tuple[int, int]] = {}
        index_off = start + header
        sparse = bool(flags & 0x01)
        offset16 = bool(flags & 0x02)
        for i in range(entry_count):
            if sparse:
                idx, rel = struct.unpack_from("<HH", data, index_off + i * 4)
                rel *= 4
            elif offset16:
                idx = i
                rel = _u16(data, index_off + i * 2)
                if rel == 0xFFFF:
                    continue
                rel *= 4
            else:
                idx = i
                rel = _u32(data, index_off + i * 4)
                if rel == NO_INDEX:
                    continue
            entry = start + entries_start + rel
            esize, eflags = struct.unpack_from("<HH", data, entry)
            if eflags & 0x0008:  # FLAG_COMPACT: the size field holds the key index
                entries[idx] = (eflags >> 8, _u32(data, entry + 4), esize)
            elif eflags & 0x0001:  # complex/bag entry, not a simple value
                continue
            else:
                key = _u32(data, entry + 4)
                v = entry + esize
                _vsize, _res0, dtype, value = struct.unpack_from("<HBBI", data, v)
                entries[idx] = (dtype, value, key)
        self._types.setdefault((package_id, type_id), []).append((is_default, entries))

    def resolve(self, value: Any, depth: int = 0) -> Any:
        """Resolve a Reference to a plain value where possible; otherwise return it unchanged."""
        if not isinstance(value, Reference) or depth > 8:
            return value
        rid = value.resource_id
        key = ((rid >> 24) & 0xFF, (rid >> 16) & 0xFF)
        index = rid & 0xFFFF
        configs = self._types.get(key, [])
        ordered = [c for c in configs if c[0]] + [c for c in configs if not c[0]]
        for _default, entries in ordered:
            if index in entries:
                dtype, data = entries[index][:2]
                resolved = _typed_value(dtype, data, NO_INDEX, self.strings)
                return self.resolve(resolved, depth + 1)
        return value

    def string_entries(self, limit: int = 100_000) -> list[tuple[str, str, str]]:
        """Default-config string resources as (type_name, key_name, value). Read-only."""
        out: list[tuple[str, str, str]] = []
        for (package_id, type_id), configs in self._types.items():
            type_names, key_names = self._names.get(package_id, ([], []))
            type_name = type_names[type_id - 1] if 0 < type_id <= len(type_names) else f"type{type_id}"
            for is_default, entries in configs:
                if not is_default:
                    continue
                for _idx, (dtype, data, key) in entries.items():
                    if dtype != TYPE_STRING or data >= len(self.strings):
                        continue
                    key_name = key_names[key] if key < len(key_names) else ""
                    out.append((type_name, key_name, self.strings[data]))
                    if len(out) >= limit:
                        return out
        return out
