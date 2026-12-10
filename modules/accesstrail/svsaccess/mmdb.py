"""Minimal, dependency-free reader for MaxMind DB (.mmdb) files.

Implements the MaxMind DB format specification v2.0
(https://maxmind.github.io/MaxMind-DB/): binary search tree with 24/28/32-bit
records, IPv4 lookups in IPv6 trees through the ::/96 subtree, and the data
section decoder (pointers, strings, doubles, bytes, unsigned/signed integers,
maps, arrays, booleans, floats). Used with GeoLite2-City/ASN and DB-IP Lite.
"""
import ipaddress
import mmap
import struct

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"


class InvalidDatabaseError(ValueError):
    pass


class Decoder:
    def __init__(self, buf, pointer_base):
        self.buf = buf
        self.pointer_base = pointer_base

    def _ctrl(self, offset):
        ctrl = self.buf[offset]
        offset += 1
        typ = ctrl >> 5
        if typ == 0:  # extended type
            typ = 7 + self.buf[offset]
            offset += 1
        return ctrl, typ, offset

    def _size(self, ctrl, offset):
        size = ctrl & 0x1F
        if size < 29:
            return size, offset
        n = size - 28
        raw = int.from_bytes(self.buf[offset:offset + n], "big")
        offset += n
        return {29: 29, 30: 285, 31: 65821}[size] + raw, offset

    def decode(self, offset):
        """Return (value, next_offset)."""
        ctrl, typ, offset = self._ctrl(offset)
        if typ == 1:  # pointer
            ss = (ctrl >> 3) & 0x3
            vvv = ctrl & 0x7
            n = ss + 1
            raw = int.from_bytes(self.buf[offset:offset + n], "big")
            if ss == 0:
                ptr = (vvv << 8) | raw
            elif ss == 1:
                ptr = ((vvv << 16) | raw) + 2048
            elif ss == 2:
                ptr = ((vvv << 24) | raw) + 526336
            else:
                ptr = raw
            value, _ = self.decode(self.pointer_base + ptr)
            return value, offset + n
        size, offset = self._size(ctrl, offset)
        buf = self.buf
        if typ == 2:
            return bytes(buf[offset:offset + size]).decode("utf-8"), offset + size
        if typ == 3:
            if size != 8:
                raise InvalidDatabaseError("double size %d" % size)
            return struct.unpack(">d", buf[offset:offset + 8])[0], offset + 8
        if typ == 4:
            return bytes(buf[offset:offset + size]), offset + size
        if typ in (5, 6, 9, 10):
            return int.from_bytes(buf[offset:offset + size], "big"), offset + size
        if typ == 8:
            v = int.from_bytes(buf[offset:offset + size], "big")
            if size == 4 and v & 0x80000000:
                v -= 1 << 32
            return v, offset + size
        if typ == 7:
            out = {}
            for _ in range(size):
                k, offset = self.decode(offset)
                v, offset = self.decode(offset)
                out[k] = v
            return out, offset
        if typ == 11:
            arr = []
            for _ in range(size):
                v, offset = self.decode(offset)
                arr.append(v)
            return arr, offset
        if typ == 14:
            return bool(size), offset
        if typ == 15:
            if size != 4:
                raise InvalidDatabaseError("float size %d" % size)
            return struct.unpack(">f", buf[offset:offset + 4])[0], offset + 4
        raise InvalidDatabaseError("unsupported data type %d" % typ)


class Reader:
    def __init__(self, path):
        with open(path, "rb") as fh:
            self._mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        buf = self._mm
        start = max(0, len(buf) - 128 * 1024)
        idx = buf.rfind(METADATA_MARKER, start)
        if idx < 0:
            raise InvalidDatabaseError("%s: metadata marker not found (not an .mmdb file)" % path)
        meta_start = idx + len(METADATA_MARKER)
        self.metadata, _ = Decoder(buf, meta_start).decode(meta_start)
        try:
            self.node_count = int(self.metadata["node_count"])
            self.record_size = int(self.metadata["record_size"])
            self.ip_version = int(self.metadata["ip_version"])
        except KeyError as exc:
            raise InvalidDatabaseError("missing metadata field %s" % exc) from exc
        if self.record_size not in (24, 28, 32):
            raise InvalidDatabaseError("unsupported record size %d" % self.record_size)
        self.node_bytes = self.record_size // 4
        self.tree_size = self.node_count * self.node_bytes
        self.data_start = self.tree_size + 16
        self.decoder = Decoder(buf, self.data_start)
        self.buf = buf
        self._ipv4_start = 0
        if self.ip_version == 6:
            node = 0
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._read_node(node, 0)
            self._ipv4_start = node

    def close(self):
        self._mm.close()

    def _read_node(self, node, bit):
        base = node * self.node_bytes
        b = self.buf
        if self.record_size == 24:
            off = base + bit * 3
            return int.from_bytes(b[off:off + 3], "big")
        if self.record_size == 28:
            if bit == 0:
                return ((b[base + 3] & 0xF0) << 20) | int.from_bytes(b[base:base + 3], "big")
            return ((b[base + 3] & 0x0F) << 24) | int.from_bytes(b[base + 4:base + 7], "big")
        off = base + bit * 4
        return int.from_bytes(b[off:off + 4], "big")

    def lookup(self, ip):
        """Return the data record for ip, or None when the address is not in the database."""
        addr = ipaddress.ip_address(ip)
        if addr.version == 6 and self.ip_version == 4:
            return None
        packed = addr.packed
        node = self._ipv4_start if (addr.version == 4 and self.ip_version == 6) else 0
        bits = len(packed) * 8
        i = 0
        while i < bits and node < self.node_count:
            bit = (packed[i >> 3] >> (7 - (i & 7))) & 1
            node = self._read_node(node, bit)
            i += 1
        if node == self.node_count:
            return None
        if node > self.node_count:
            offset = node - self.node_count - 16
            return self.decoder.decode(self.data_start + offset)[0]
        raise InvalidDatabaseError("invalid search tree (lookup ended on an internal node)")
