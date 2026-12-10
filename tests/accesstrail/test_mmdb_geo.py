import struct

import pytest

import mmdbwriter
from svsaccess.geo import Geo, address_scope, haversine_km
from svsaccess.mmdb import Decoder, InvalidDatabaseError, Reader


def test_ipv4_ipv6_lookup_and_miss(geodb):
    r = Reader(geodb[0])
    assert r.ip_version == 6 and r.record_size == 24
    assert r.lookup("81.10.200.1")["city"]["names"]["en"] == "Paris"
    assert r.lookup("2a00:1450:4001::1")["country"]["iso_code"] == "DE"
    assert r.lookup("1.1.1.1") is None


def test_decoder_types_and_pointers():
    # map {"a": ptr->"hello", "n": int32 -2, "f": float 1.5, "b": true, "u": uint64 2**40}
    data = mmdbwriter.encode("hello")
    ptr = bytes([0b00100000, 0])  # pointer size 0 -> offset 0
    int32 = bytes([0x04, 0x01]) + struct.pack(">i", -2)  # extended type 8 (7+1), size 4
    flt = bytes([0x04, 0x08]) + struct.pack(">f", 1.5)   # extended type 15 (7+8)
    body = (bytes([0xE5]) + mmdbwriter.encode("a") + ptr + mmdbwriter.encode("n") + int32 + mmdbwriter.encode("f") + flt
            + mmdbwriter.encode("b") + mmdbwriter.encode(True) + mmdbwriter.encode("u") + mmdbwriter.encode(2 ** 40))
    buf = data + body
    v, end = Decoder(buf, 0).decode(len(data))
    assert v == {"a": "hello", "n": -2, "f": 1.5, "b": True, "u": 2 ** 40}
    assert end == len(buf)


def test_rejects_non_mmdb(tmp_path):
    p = tmp_path / "x.mmdb"
    p.write_bytes(b"not a database" * 10)
    with pytest.raises(InvalidDatabaseError):
        Reader(str(p))


def test_geo_enrichment_and_scopes(geodb):
    g = Geo(*geodb)
    assert g.provider == "DB-IP" and "DB-IP" in g.attribution()
    r = g.lookup("81.10.1.2")
    assert (r["country_code"], r["city"], r["asn"]) == ("FR", "Paris", 3215)
    assert g.lookup("10.99.0.6")["scope"] == "private"
    assert g.lookup("127.0.0.1")["scope"] == "loopback"
    assert address_scope("100.64.1.1") == "cgnat"
    assert address_scope("::ffff:10.0.0.1") == "private"
    assert address_scope("not-an-ip") == "invalid"


def test_haversine():
    assert 9600 < haversine_km(48.8566, 2.3522, 35.6762, 139.6503) < 9800
