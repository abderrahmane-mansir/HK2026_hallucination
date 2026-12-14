"""Read-only smoke test against the running API. No local test keys required."""
import argparse
import json
from urllib.parse import urljoin
from urllib.request import urlopen


def check(base):
    def read(path):
        with urlopen(urljoin(base, path), timeout=20) as response:
            assert response.status == 200, path
            return response.read()

    index = read("/ui/")
    assert b"VERITAS" in index
    for file in ("veritas.js", "veritas.css"):
        assert file.encode() in index
        assert len(read("/ui/" + file)) > 1000
    config = json.loads(read("/ui-config"))
    assert set(config) == {"grafana_port"} and 1 <= config["grafana_port"] <= 65535
    assert json.loads(read("/health"))["status"] == "healthy"
    nodes = json.loads(read("/storage/status"))["nodes"]
    for node in ("n2", "n3"):
        assert nodes[node]["object_lock_mode"] == "COMPLIANCE"
        assert nodes[node]["retention_days"] >= 365
    print("PASS VERITAS, Grafana port, health, N2 and N3 retention")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:19443")
    check(parser.parse_args().url)

