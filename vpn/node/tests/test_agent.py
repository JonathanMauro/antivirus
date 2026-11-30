import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import tkv_node_agent as a  # noqa: E402

DUMP = (
    "cHJpdmF0ZQ==\tTk9ERUtFWQ==\t51820\toff\n"
    "UEVFUjE=\t(none)\t198.51.100.7:50000\t10.66.0.2/32,fd66:7476:6b76::2/128\t1700000000\t100\t200\t25\n"
    "UEVFUjI=\t(none)\t(none)\t10.66.0.3/32\t0\t0\t0\toff\n"
)


def test_parse_wg_dump():
    key, peers = a.parse_wg_dump(DUMP)
    assert key == "Tk9ERUtFWQ=="
    assert set(peers) == {"UEVFUjE=", "UEVFUjI="}
    assert peers["UEVFUjE="].allowed_ips == frozenset({"10.66.0.2/32", "fd66:7476:6b76::2/128"})
    assert peers["UEVFUjI="].latest_handshake == 0


def test_plan_peer_changes():
    _, current = a.parse_wg_dump(DUMP)
    desired = {
        "UEVFUjE=": frozenset({"10.66.0.2/32", "fd66:7476:6b76::2/128"}),  # igual: nada a fazer
        "Tk9WTw==": frozenset({"10.66.0.4/32"}),  # novo
    }
    upsert, remove = a.plan_peer_changes(current, desired)
    assert upsert == {"Tk9WTw==": frozenset({"10.66.0.4/32"})}
    assert remove == ["UEVFUjI="]


def test_cpu_usage():
    stat1 = "cpu  100 0 100 800 0 0 0 0 0 0\n"
    stat2 = "cpu  150 0 150 900 0 0 0 0 0 0\n"
    usage = a.cpu_usage(a.parse_proc_stat(stat1), a.parse_proc_stat(stat2))
    assert abs(usage - 0.5) < 1e-9


def test_meminfo():
    text = "MemTotal:       1000 kB\nMemFree:  100 kB\nMemAvailable:    250 kB\n"
    assert abs(a.parse_meminfo(text) - 0.75) < 1e-9
