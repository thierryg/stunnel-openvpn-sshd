"""Tiny MaxMind DB writer used only by tests (IPv6 tree, 24-bit records, IPv4 under ::/96)."""
import ipaddress
import struct


def _ctrl(typ, size):
    out = bytearray()
    if typ <= 7:
        first = typ << 5
        ext = b""
    else:
        first = 0
        ext = bytes([typ - 7])
    if size < 29:
        out.append(first | size)
        out += ext
    elif size < 285:
        out.append(first | 29)
        out += ext + bytes([size - 29])
    elif size < 65821:
        out.append(first | 30)
        out += ext + (size - 285).to_bytes(2, "big")
    else:
        out.append(first | 31)
        out += ext + (size - 65821).to_bytes(3, "big")
    return bytes(out)


def encode(v):
    if isinstance(v, bool):
        return _ctrl(14, int(v))
    if isinstance(v, str):
        b = v.encode()
        return _ctrl(2, len(b)) + b
    if isinstance(v, float):
        return _ctrl(3, 8) + struct.pack(">d", v)
    if isinstance(v, int):
        b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big") if v else b""
        return _ctrl(6 if v < 2 ** 32 else 9, len(b)) + b
    if isinstance(v, dict):
        return _ctrl(7, len(v)) + b"".join(encode(k) + encode(x) for k, x in v.items())
    if isinstance(v, list):
        return _ctrl(11, len(v)) + b"".join(encode(x) for x in v)
    raise TypeError(type(v))


def write(path, records, database_type="GeoLite2-City", description="test"):
    """records: list of (cidr, dict)."""
    data = bytearray()
    nodes = [[None, None]]
    for cidr, rec in records:
        net = ipaddress.ip_network(cidr)
        if net.version == 4:
            bits = "0" * 96 + format(int(net.network_address), "032b")[:net.prefixlen]
        else:
            bits = format(int(net.network_address), "0128b")[:net.prefixlen]
        off = len(data)
        data += encode(rec)
        node = 0
        for i, b in enumerate(bits):
            b = int(b)
            if i == len(bits) - 1:
                nodes[node][b] = ("data", off)
            else:
                nxt = nodes[node][b]
                if nxt is None or nxt[0] != "node":
                    nodes.append([None, None])
                    nodes[node][b] = ("node", len(nodes) - 1)
                node = nodes[node][b][1]
    count = len(nodes)

    def val(x):
        if x is None:
            return count
        return x[1] if x[0] == "node" else count + 16 + x[1]
    tree = b"".join(val(l).to_bytes(3, "big") + val(r).to_bytes(3, "big") for l, r in nodes)
    meta = {"node_count": count, "record_size": 24, "ip_version": 6, "database_type": database_type,
            "description": {"en": description}, "languages": ["en"], "binary_format_major_version": 2,
            "binary_format_minor_version": 0, "build_epoch": 1700000000}
    with open(path, "wb") as fh:
        fh.write(tree + b"\x00" * 16 + bytes(data) + b"\xab\xcd\xefMaxMind.com" + encode(meta))
