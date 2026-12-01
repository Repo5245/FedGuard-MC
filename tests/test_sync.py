import gzip
import json
import sys

sys.path.insert(0, "scripts")
import sync_cloud_logs as S  # noqa: E402


def test_flatten_aws_decompresses_each_object_once(tmp_path):
    raw, out = tmp_path / "raw", tmp_path / "out"
    (raw / "AWSLogs/1/vpcflowlogs/2026/11/27").mkdir(parents=True)
    out.mkdir()
    obj = raw / "AWSLogs/1/vpcflowlogs/2026/11/27/a.log.gz"
    with gzip.open(obj, "wt") as f:
        f.write("version account-id\n2 1 eni-1 10.0.0.1 10.0.0.2 1 443 6 1 1 1 2 ACCEPT OK\n")
    assert S.flatten_aws(str(raw), str(out)) == 1
    assert S.flatten_aws(str(raw), str(out)) == 0                     # nothing new the second time
    (txt,) = out.glob("*.txt")
    assert "ACCEPT OK" in txt.read_text()


def test_flatten_azure_skips_partial_and_recopies_grown_blobs(tmp_path):
    raw, out = tmp_path / "raw", tmp_path / "out"
    (raw / "y=2026/h=10").mkdir(parents=True)
    out.mkdir()
    blob = raw / "y=2026/h=10/PT1H.json"
    blob.write_text('{"records": [')                                 # caught mid-write
    assert S.flatten_azure(str(raw), str(out)) == 0
    blob.write_text(json.dumps({"records": []}))
    assert S.flatten_azure(str(raw), str(out)) == 1
    blob.write_text(json.dumps({"records": [{"x": 1}]}))             # Azure appends to the hourly blob
    assert S.flatten_azure(str(raw), str(out)) == 1
    assert len(list(out.glob("*.json"))) == 1
