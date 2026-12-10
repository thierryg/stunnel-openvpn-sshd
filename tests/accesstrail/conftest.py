import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "modules", "accesstrail"))
sys.path.insert(0, HERE)

import pytest  # noqa: E402
import mmdbwriter  # noqa: E402

CLI = os.path.join(ROOT, "modules", "accesstrail", "svs-access")

CITY = [
    ("81.10.0.0/16", {"country": {"iso_code": "FR", "names": {"en": "France"}}, "city": {"names": {"en": "Paris"}},
                      "subdivisions": [{"names": {"en": "Ile-de-France"}}],
                      "location": {"latitude": 48.8566, "longitude": 2.3522, "accuracy_radius": 20}}),
    ("45.10.0.0/16", {"country": {"iso_code": "JP", "names": {"en": "Japan"}}, "city": {"names": {"en": "Tokyo"}},
                      "location": {"latitude": 35.6762, "longitude": 139.6503, "accuracy_radius": 50}}),
    ("2a00:1450::/32", {"country": {"iso_code": "DE", "names": {"en": "Germany"}}, "city": {"names": {"en": "Berlin"}},
                        "location": {"latitude": 52.52, "longitude": 13.405, "accuracy_radius": 100}}),
    ("91.20.0.0/16", {"country": {"iso_code": "FR", "names": {"en": "France"}}, "city": {"names": {"en": "Lyon"}},
                      "location": {"latitude": 45.764, "longitude": 4.8357, "accuracy_radius": 20}}),
]
ASN = [("81.10.0.0/16", {"autonomous_system_number": 3215, "autonomous_system_organization": "Example Telecom FR"}),
       ("45.10.0.0/16", {"autonomous_system_number": 2516, "autonomous_system_organization": "Example JP"})]


@pytest.fixture
def geodb(tmp_path):
    city, asn = tmp_path / "city.mmdb", tmp_path / "asn.mmdb"
    mmdbwriter.write(str(city), CITY, "DBIP-City-Lite", "dbip.com IP to City Lite")
    mmdbwriter.write(str(asn), ASN, "DBIP-ASN-Lite", "dbip.com IP to ASN Lite")
    return str(city), str(asn)


@pytest.fixture
def env(tmp_path, geodb):
    e = dict(os.environ)
    spool = tmp_path / "spool"
    spool.mkdir()
    e.update(SVS_STATE=str(tmp_path / "state"), SVS_ACCESS_DB=str(tmp_path / "access.db"),
             SVS_ACCESS_SPOOL=str(spool), SVS_GEOIP_CITY=geodb[0], SVS_GEOIP_ASN=geodb[1],
             SVS_ACCESS_ALERT_LOG=str(tmp_path / "alerts.jsonl"), PATH=os.environ["PATH"])
    return e
