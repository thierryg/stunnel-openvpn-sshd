"""GeoIP enrichment: city/country/coordinates and autonomous system.

Databases (operator-provided, never committed to Git):
  * MaxMind GeoLite2-City.mmdb + GeoLite2-ASN.mmdb (free account + license key, geoipupdate)
  * DB-IP Lite dbip-city-lite-YYYY-MM.mmdb + dbip-asn-lite-YYYY-MM.mmdb (CC BY 4.0,
    attribution "IP Geolocation by DB-IP" required wherever the data is displayed)
Both use the MaxMind City/ASN schema. Non-public addresses are labelled, not looked up.
Geolocation is approximate (city level at best; often wrong for mobile/CGNAT/VPN egress).
"""
import ipaddress
import math

from .mmdb import Reader

PRIVATE_LABEL = {
    "private": "Private network",
    "loopback": "Loopback",
    "cgnat": "Carrier-grade NAT (100.64.0.0/10)",
    "link-local": "Link-local",
    "reserved": "Reserved/documentation",
}

_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def address_scope(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a.is_loopback:
        return "loopback"
    if a.version == 4 and a in _CGNAT:
        return "cgnat"
    if a.is_link_local:
        return "link-local"
    if a.is_private:
        return "private"
    if a.is_reserved or a.is_multicast or a.is_unspecified:
        return "reserved"
    return "public"


def _name(rec, *path):
    cur = rec
    for p in path:
        if isinstance(cur, dict):
            cur = cur.get(p)
        elif isinstance(cur, list) and isinstance(p, int) and len(cur) > p:
            cur = cur[p]
        else:
            return None
    return cur


class Geo:
    def __init__(self, city_db=None, asn_db=None):
        self.city = Reader(city_db) if city_db else None
        self.asn = Reader(asn_db) if asn_db else None
        self.provider = None
        if self.city:
            dbtype = str(self.city.metadata.get("database_type", ""))
            desc = self.city.metadata.get("description", {})
            text = (dbtype + " " + " ".join(str(v) for v in desc.values())).lower() if isinstance(desc, dict) else dbtype.lower()
            self.provider = "DB-IP" if "db-ip" in text or "dbip" in text else "MaxMind" if "geolite" in text or "geoip" in text else dbtype

    @property
    def available(self):
        return self.city is not None

    def attribution(self):
        if self.provider == "DB-IP":
            return "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
        if self.provider == "MaxMind":
            return "This product includes GeoLite2 data created by MaxMind (https://www.maxmind.com)"
        return ""

    def lookup(self, ip):
        """Return a dict with scope, country_code, country, region, city, lat, lon, asn, as_org."""
        scope = address_scope(ip)
        out = {"scope": scope, "country_code": None, "country": None, "region": None,
               "city": None, "lat": None, "lon": None, "accuracy_km": None, "asn": None, "as_org": None}
        if scope != "public":
            out["country"] = PRIVATE_LABEL.get(scope, scope)
            return out
        if self.city:
            rec = self.city.lookup(ip) or {}
            out["country_code"] = _name(rec, "country", "iso_code")
            out["country"] = _name(rec, "country", "names", "en")
            out["region"] = _name(rec, "subdivisions", 0, "names", "en")
            out["city"] = _name(rec, "city", "names", "en")
            out["lat"] = _name(rec, "location", "latitude")
            out["lon"] = _name(rec, "location", "longitude")
            out["accuracy_km"] = _name(rec, "location", "accuracy_radius")
        if self.asn:
            rec = self.asn.lookup(ip) or {}
            out["asn"] = rec.get("autonomous_system_number")
            out["as_org"] = rec.get("autonomous_system_organization")
        return out


def haversine_km(lat1, lon1, lat2, lon2):
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))
