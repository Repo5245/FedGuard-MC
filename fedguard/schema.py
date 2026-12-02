"""C1 - Cloud-agnostic schema harmonisation.

Every cloud / flow-sensor speaks a different "language":
  * AWS VPC Flow Logs, Azure VNet flow logs, GCP VPC flow logs   (live deployment)
  * Argus (UNSW-NB15), CICFlowMeter (CIC-IDS2017), Zeek (ToN-IoT) (offline benchmark)

This module maps each of them to
  1. a small CANONICAL feature block that every source can (partially) fill,
     plus a missing-value mask, and
  2. the source's NATIVE feature block, which stays private to that cloud and
     is consumed by a per-cloud learned adapter (see model.py).
It also maps every dataset's attack labels onto one shared taxonomy.
"""
from __future__ import annotations

import json
import re

import numpy as np
import pandas as pd

# --------------------------------------------------------------------------- #
# Shared label taxonomy                                                       #
# --------------------------------------------------------------------------- #
CLASSES = ["Benign", "DoS", "Recon", "BruteForce", "WebExploit", "Malware", "Other"]
CLASS_ID = {c: i for i, c in enumerate(CLASSES)}

_LABEL_MAP = {
    # ---- CIC-IDS2017 -------------------------------------------------------
    "benign": "Benign",
    "dos hulk": "DoS", "dos goldeneye": "DoS", "dos slowloris": "DoS",
    "dos slowhttptest": "DoS", "ddos": "DoS",
    "portscan": "Recon",
    "ftp-patator": "BruteForce", "ssh-patator": "BruteForce",
    "web attack brute force": "BruteForce",
    "web attack xss": "WebExploit", "web attack sql injection": "WebExploit",
    "heartbleed": "WebExploit",
    "bot": "Malware", "infiltration": "Malware",
    # ---- UNSW-NB15 ---------------------------------------------------------
    "normal": "Benign", "": "Benign",
    "dos": "DoS",
    "reconnaissance": "Recon", "analysis": "Recon",
    "exploits": "WebExploit", "shellcode": "WebExploit",
    "backdoor": "Malware", "backdoors": "Malware", "worms": "Malware",
    "fuzzers": "Other", "generic": "Other",
    # ---- ToN-IoT -----------------------------------------------------------
    "ddos": "DoS", "scanning": "Recon", "password": "BruteForce",
    "injection": "WebExploit", "xss": "WebExploit",
    "ransomware": "Malware", "mitm": "Other",
}


def harmonise_label(raw: str) -> int:
    s = str(raw).strip().lower()
    s = re.sub(r"[^a-z0-9\- ]+", " ", s)      # 'Web Attack \x96 XSS' -> 'web attack   xss'
    s = re.sub(r"\s+", " ", s).strip()
    if s == "nan":
        s = ""
    if s not in _LABEL_MAP:
        raise KeyError(f"unknown attack label {raw!r}")
    return CLASS_ID[_LABEL_MAP[s]]


# --------------------------------------------------------------------------- #
# Canonical flow schema                                                       #
# --------------------------------------------------------------------------- #
# Fields every cloud flow log can express (possibly missing -> mask=1).
CANON_NUMERIC = ["duration", "src_bytes", "dst_bytes", "src_pkts", "dst_pkts"]
PROTO_VOCAB = ["tcp", "udp", "icmp", "other"]
# Port buckets: semantically meaningful services, not raw port numbers.
PORT_BUCKETS = {
    "web": {80, 443, 8080, 8443, 8000, 8888},
    "ssh": {22}, "ftp": {20, 21}, "dns": {53}, "mail": {25, 110, 143, 465, 587, 993, 995},
    "smb_rpc": {135, 137, 138, 139, 445}, "rdp": {3389}, "db": {1433, 1521, 3306, 5432, 6379, 27017},
    "iot": {1883, 8883, 5683, 502},
}
PORT_VOCAB = list(PORT_BUCKETS) + ["well_known_other", "registered", "ephemeral", "unknown"]

META_COLS = ["ts", "src_ip", "dst_ip", "label", "cloud"]


def port_bucket(p) -> str:
    try:
        p = int(float(p))
    except (TypeError, ValueError):
        return "unknown"
    for name, ports in PORT_BUCKETS.items():
        if p in ports:
            return name
    if p < 1024:
        return "well_known_other"
    if p < 49152:
        return "registered"
    return "ephemeral"


def proto_name(p) -> str:
    s = str(p).strip().lower()
    return {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmp"}.get(s, s if s in PROTO_VOCAB else "other")


def canonical_feature_names() -> list[str]:
    names = []
    for c in CANON_NUMERIC:
        names += [f"log_{c}", f"miss_{c}"]
    names += ["log_bytes_per_pkt", "byte_ratio", "log_iat_src"]
    names += [f"proto_{p}" for p in PROTO_VOCAB] + [f"port_{p}" for p in PORT_VOCAB]
    return names


def build_canonical(df: pd.DataFrame) -> np.ndarray:
    """df must contain META_COLS + CANON_NUMERIC (NaN = not reported) + proto + dst_port."""
    cols = []
    for c in CANON_NUMERIC:
        v = pd.to_numeric(df[c], errors="coerce").astype(float)
        miss = v.isna().to_numpy()
        cols += [np.log1p(np.clip(v.fillna(0).to_numpy(), 0, None)), miss.astype(float)]
    sb = pd.to_numeric(df["src_bytes"], errors="coerce").fillna(0).to_numpy(float)
    db = pd.to_numeric(df["dst_bytes"], errors="coerce").fillna(0).to_numpy(float)
    sp = pd.to_numeric(df["src_pkts"], errors="coerce").fillna(0).to_numpy(float)
    dp = pd.to_numeric(df["dst_pkts"], errors="coerce").fillna(0).to_numpy(float)
    cols.append(np.log1p((sb + db) / np.maximum(sp + dp, 1)))
    cols.append(sb / np.maximum(sb + db, 1))
    cols.append(np.log1p(df["iat_src"].to_numpy(float)))
    pr = df["proto"].map(proto_name)
    cols += [(pr == p).to_numpy(float) for p in PROTO_VOCAB]
    pb = df["dst_port"].map(port_bucket)
    cols += [(pb == p).to_numpy(float) for p in PORT_VOCAB]
    X = np.stack(cols, axis=1).astype(np.float32)
    return np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)


def add_temporal_context(df: pd.DataFrame) -> pd.DataFrame:
    """Seconds since the previous flow from the same source (temporal signal)."""
    df = df.sort_values("ts", kind="stable").reset_index(drop=True)
    t = df["ts"].astype("int64") / 1e9
    df["iat_src"] = t.groupby(df["src_ip"]).diff().fillna(0).clip(lower=0).to_numpy()
    return df


# --------------------------------------------------------------------------- #
# Offline benchmark sources (each dataset = one cloud's sensor format)        #
# --------------------------------------------------------------------------- #
# Fields that are known shortcut / leakage features are dropped (Arp et al. 2022;
# Engelen et al. 2021): IP/port identifiers, timestamps, TTLs, Flow IDs.
UNSW_COLS = ["srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes", "dbytes",
             "sttl", "dttl", "sloss", "dloss", "service", "Sload", "Dload", "Spkts", "Dpkts",
             "swin", "dwin", "stcpb", "dtcpb", "smeansz", "dmeansz", "trans_depth", "res_bdy_len",
             "Sjit", "Djit", "Stime", "Ltime", "Sintpkt", "Dintpkt", "tcprtt", "synack", "ackdat",
             "is_sm_ips_ports", "ct_state_ttl", "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd",
             "ct_srv_src", "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm",
             "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "Label"]
UNSW_DROP = {"srcip", "sport", "dstip", "dsport", "Stime", "Ltime", "sttl", "dttl", "ct_state_ttl",
             "stcpb", "dtcpb", "attack_cat", "Label", "proto", "state", "service"}


def from_unsw(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    d = pd.DataFrame({
        "ts": pd.to_datetime(pd.to_numeric(raw["Stime"], errors="coerce"), unit="s"),
        "src_ip": raw["srcip"].astype(str), "dst_ip": raw["dstip"].astype(str),
        "label": raw["attack_cat"].fillna("").map(harmonise_label),
        "duration": raw["dur"], "src_bytes": raw["sbytes"], "dst_bytes": raw["dbytes"],
        "src_pkts": raw["Spkts"], "dst_pkts": raw["Dpkts"],
        "proto": raw["proto"], "dst_port": raw["dsport"],
    })
    native = raw.drop(columns=[c for c in UNSW_DROP if c in raw.columns])
    native = pd.concat([native, pd.get_dummies(raw["state"].astype(str).str.strip(), prefix="state").iloc[:, :12],
                        pd.get_dummies(raw["service"].astype(str).str.strip(), prefix="svc").iloc[:, :12]], axis=1)
    return d, native


CIC_DROP = {"Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Timestamp",
            "Label", "Protocol", "Fwd Header Length.1"}


def from_cicids(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    raw = raw.rename(columns=lambda c: c.strip())
    d = pd.DataFrame({
        "ts": pd.to_datetime(raw["Timestamp"], dayfirst=True, format="mixed", errors="coerce"),
        "src_ip": raw["Source IP"].astype(str), "dst_ip": raw["Destination IP"].astype(str),
        "label": raw["Label"].map(harmonise_label),
        "duration": pd.to_numeric(raw["Flow Duration"], errors="coerce") / 1e6,
        "src_bytes": raw["Total Length of Fwd Packets"], "dst_bytes": raw["Total Length of Bwd Packets"],
        "src_pkts": raw["Total Fwd Packets"], "dst_pkts": raw["Total Backward Packets"],
        "proto": raw["Protocol"], "dst_port": raw["Destination Port"],
    })
    native = raw.drop(columns=[c for c in CIC_DROP if c in raw.columns])
    return d, native


TON_DROP = {"ts", "src_ip", "src_port", "dst_ip", "dst_port", "label", "type", "proto", "service",
            "conn_state", "dns_query", "ssl_subject", "ssl_issuer", "http_uri", "http_user_agent",
            "http_orig_mime_types", "http_resp_mime_types", "weird_name", "weird_addl", "ssl_version",
            "ssl_cipher", "http_method", "http_version"}


def _pseudo_time_by_block(labels: pd.Series, span_s: float = 86400.0, start: float = 1.556e9) -> pd.Series:
    """ToN-IoT's train_test file has no timestamps and is sorted by attack type. Keep each type's internal
    order but spread every type uniformly over one shared time span, so classes interleave like concurrent
    traffic (documented as a limitation; the full Network_dataset_*.csv files carry real timestamps)."""
    pos = labels.groupby(labels).cumcount()
    size = labels.map(labels.value_counts())
    return pd.Series(start + (pos + 0.5) / size * span_s, index=labels.index)


def from_toniot(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    ts = raw["ts"] if "ts" in raw.columns else _pseudo_time_by_block(raw["type"])
    d = pd.DataFrame({
        "ts": pd.to_datetime(pd.to_numeric(ts, errors="coerce"), unit="s"),
        "src_ip": raw["src_ip"].astype(str), "dst_ip": raw["dst_ip"].astype(str),
        "label": raw["type"].map(harmonise_label),
        "duration": raw["duration"], "src_bytes": raw["src_bytes"], "dst_bytes": raw["dst_bytes"],
        "src_pkts": raw["src_pkts"], "dst_pkts": raw["dst_pkts"],
        "proto": raw["proto"], "dst_port": raw["dst_port"],
    })
    native = raw.drop(columns=[c for c in TON_DROP if c in raw.columns])
    native = pd.concat([native, pd.get_dummies(raw["conn_state"].astype(str), prefix="cs").iloc[:, :12],
                        pd.get_dummies(raw["service"].astype(str), prefix="svc").iloc[:, :12]], axis=1)
    return d, native


# --------------------------------------------------------------------------- #
# Live cloud flow logs (real AWS / Azure / GCP deployment)                    #
# --------------------------------------------------------------------------- #
def from_aws_vpc_flow_logs(lines: list[str]) -> tuple[pd.DataFrame, pd.DataFrame]:
    """AWS VPC Flow Logs, default v2 format (space separated, with header line).
    version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status
    AWS records ONE direction per record -> dst_bytes/dst_pkts are missing (mask=1)."""
    rows = [l.split() for l in lines if l and not l.startswith("version")]
    raw = pd.DataFrame(rows, columns=["version", "account_id", "interface_id", "srcaddr", "dstaddr", "srcport",
                                      "dstport", "protocol", "packets", "bytes", "start", "end", "action",
                                      "log_status"])
    raw = raw[raw["log_status"] == "OK"]
    num = lambda c: pd.to_numeric(raw[c], errors="coerce")
    d = pd.DataFrame({
        "ts": pd.to_datetime(num("start"), unit="s"), "src_ip": raw["srcaddr"], "dst_ip": raw["dstaddr"],
        "label": 0, "duration": num("end") - num("start"), "src_bytes": num("bytes"), "dst_bytes": np.nan,
        "src_pkts": num("packets"), "dst_pkts": np.nan, "proto": raw["protocol"], "dst_port": raw["dstport"],
    })
    native = pd.DataFrame({"action_reject": (raw["action"] == "REJECT").astype(float)})
    return d.reset_index(drop=True), native.reset_index(drop=True)


def from_azure_vnet_flow_logs(records: list[dict]) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Azure VNet flow logs (JSON 'records' blob). flowTuples are
    ts,srcIP,dstIP,srcPort,dstPort,protocol,direction,flowState,encryption,pktsS2D,bytesS2D,pktsD2S,bytesD2S"""
    out = []
    for rec in records:
        for fr in rec.get("flowRecords", {}).get("flows", []):
            for g in fr.get("flowGroups", []):
                for t in g.get("flowTuples", []):
                    p = t.split(",")
                    if len(p) < 13:
                        continue
                    out.append(dict(ts=int(p[0]) / 1000, src_ip=p[1], dst_ip=p[2], dst_port=p[4],
                                    proto=p[5], direction=p[6], state=p[7], src_pkts=p[9], src_bytes=p[10],
                                    dst_pkts=p[11], dst_bytes=p[12], acl=fr.get("aclID", "")))
    raw = pd.DataFrame(out)
    num = lambda c: pd.to_numeric(raw[c], errors="coerce")
    d = pd.DataFrame({
        "ts": pd.to_datetime(raw["ts"], unit="s"), "src_ip": raw["src_ip"], "dst_ip": raw["dst_ip"], "label": 0,
        "duration": np.nan, "src_bytes": num("src_bytes"), "dst_bytes": num("dst_bytes"),
        "src_pkts": num("src_pkts"), "dst_pkts": num("dst_pkts"),
        "proto": raw["proto"].map({"6": "tcp", "17": "udp", "1": "icmp"}).fillna("other"), "dst_port": raw["dst_port"],
    })
    native = pd.concat([pd.get_dummies(raw["state"], prefix="state"),
                        (raw["direction"] == "I").astype(float).rename("inbound")], axis=1)
    return d, native


def from_gcp_vpc_flow_logs(entries: list[dict]) -> tuple[pd.DataFrame, pd.DataFrame]:
    """GCP VPC flow logs as exported from Cloud Logging (one JSON LogEntry each)."""
    out = []
    for e in entries:
        j = e.get("jsonPayload", e)
        c = j.get("connection", {})
        out.append(dict(start=j.get("start_time"), end=j.get("end_time"), src_ip=c.get("src_ip"),
                        dst_ip=c.get("dest_ip"), dst_port=c.get("dest_port"), proto=c.get("protocol"),
                        src_bytes=j.get("bytes_sent"), src_pkts=j.get("packets_sent"),
                        rtt=j.get("rtt_msec"), reporter=j.get("reporter")))
    raw = pd.DataFrame(out)
    # format="ISO8601" accepts timestamps both with and without fractional seconds; without it, pandas
    # locks onto the first row's format (real GCP logs carry microseconds) and rejects rows that lack them.
    st, en = (pd.to_datetime(raw["start"], utc=True, format="ISO8601"),
              pd.to_datetime(raw["end"], utc=True, format="ISO8601"))
    d = pd.DataFrame({
        "ts": st.dt.tz_localize(None), "src_ip": raw["src_ip"], "dst_ip": raw["dst_ip"], "label": 0,
        "duration": (en - st).dt.total_seconds(), "src_bytes": pd.to_numeric(raw["src_bytes"], errors="coerce"),
        "dst_bytes": np.nan, "src_pkts": pd.to_numeric(raw["src_pkts"], errors="coerce"), "dst_pkts": np.nan,
        "proto": raw["proto"].astype(str), "dst_port": raw["dst_port"],
    })
    native = pd.DataFrame({"rtt_ms": pd.to_numeric(raw["rtt"], errors="coerce").fillna(0),
                           "reporter_dest": (raw["reporter"] == "DEST").astype(float)})
    return d, native


SOURCES = {"unsw": from_unsw, "cicids": from_cicids, "toniot": from_toniot,
           "aws": from_aws_vpc_flow_logs, "azure": from_azure_vnet_flow_logs, "gcp": from_gcp_vpc_flow_logs}


def native_matrix(native: pd.DataFrame) -> tuple[np.ndarray, list[str]]:
    native = native.apply(pd.to_numeric, errors="coerce").astype(float)
    native = native.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    keep = native.columns[native.std() > 0]
    X = native[keep].to_numpy()
    X = np.sign(X) * np.log1p(np.abs(X))          # heavy-tailed counters
    return X.astype(np.float32), [str(c) for c in keep]


def save_feature_names(path, canon, native):
    with open(path, "w") as f:
        json.dump({"canonical": canon, "native": native}, f, indent=1)
