import numpy as np
import pandas as pd
import pytest

from fedguard import schema as S


@pytest.mark.parametrize("raw,expected", [
    ("BENIGN", "Benign"), ("DoS Hulk", "DoS"), ("PortScan", "Recon"), ("SSH-Patator", "BruteForce"),
    ("Web Attack \x96 XSS", "WebExploit"), ("Bot", "Malware"), ("Normal", "Benign"), (float("nan"), "Benign"),
])
def test_labels_map_to_shared_taxonomy(raw, expected):
    assert S.CLASSES[S.harmonise_label(raw)] == expected


def test_unknown_label_is_rejected():
    with pytest.raises(KeyError):
        S.harmonise_label("definitely not an attack name")


def _aws_lines():
    return ["version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status",
            "2 1 eni-1 10.0.0.1 10.0.0.2 40000 443 6 10 5000 1764150000 1764150003 ACCEPT OK",
            "2 1 eni-1 10.0.0.3 10.0.0.2 40001 22 6 3 180 1764150001 1764150001 REJECT OK",
            "2 1 eni-1 - - - - - - - 1764150002 1764150002 - NODATA"]


def test_aws_flow_logs_parse_to_canonical_schema():
    d, native = S.from_aws_vpc_flow_logs(_aws_lines())
    assert len(d) == 2                                    # NODATA record skipped
    assert d["dst_bytes"].isna().all()                    # AWS v2 has no reverse direction
    X = S.build_canonical(S.add_temporal_context(d))
    assert X.shape == (2, len(S.canonical_feature_names()))
    assert np.isfinite(X).all()


def test_canonical_dimension_is_identical_across_providers():
    names = S.canonical_feature_names()
    d = pd.DataFrame({"ts": pd.to_datetime([0, 1], unit="s"), "src_ip": ["a", "b"], "dst_ip": ["c", "c"],
                      "label": 0, "duration": [1.0, np.nan], "src_bytes": [10, 20], "dst_bytes": [np.nan, 5],
                      "src_pkts": [1, 2], "dst_pkts": [np.nan, 1], "proto": ["tcp", "udp"], "dst_port": [80, 53]})
    assert S.build_canonical(S.add_temporal_context(d)).shape[1] == len(names)
