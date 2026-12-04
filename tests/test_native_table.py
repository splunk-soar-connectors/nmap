# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Native table metadata and nested scan output contracts."""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from src import helpers
from src.actions import scan_network
from src.app import Asset, app


def test_native_table_columns_keep_legacy_paths_and_indicator_types():
    metadata = app.get_actions()["nmap_scan"].meta.model_dump()
    assert metadata["render"] == {"type": "table"}
    columns = [field for field in metadata["output"] if "column_name" in field]
    names = [field["column_name"] for field in columns]
    assert len(names) == len(set(names))
    assert [field["column_order"] for field in columns] == list(range(len(columns)))
    by_name = {field["column_name"]: field for field in columns}
    assert by_name["Scan Target"]["data_path"] == "action_result.parameter.ip_hostname"
    assert by_name["Host IP"]["contains"] == ["ip"]
    assert by_name["Hostname"]["contains"] == ["host name"]
    for protocol in ("tcp", "udp"):
        prefix = f"action_result.data.*.hosts.*.{protocol}.ports.*"
        assert by_name[f"{protocol.upper()} Port"]["data_path"] == f"{prefix}.port"
        assert by_name[f"{protocol.upper()} Port"]["contains"] == ["port"]
        for suffix, name in (
            ("state", "State"),
            ("reason", "Reason"),
            ("service.name", "Service"),
            ("service.product", "Product"),
            ("cpe", "CPE"),
            ("scripts.*.name", "NSE Script"),
            ("scripts.*.output", "NSE Output"),
        ):
            assert (
                by_name[f"{protocol.upper()} {name}"]["data_path"]
                == f"{prefix}.{suffix}"
            )
    assert (
        by_name["Host NSE Output"]["data_path"]
        == "action_result.data.*.hosts.*.scripts.*.output"
    )


@pytest.mark.parametrize("protocol", ["tcp", "udp"])
@pytest.mark.parametrize("with_script", [True, False])
def test_native_table_models_preserve_nested_scan_payload(
    monkeypatch, protocol, with_script
):
    service = SimpleNamespace(
        name="example",
        product="Example Server",
        cpes=["cpe:/a:example:server:1"],
        all_scripts=lambda: [("port-script", "port details")],
    )
    port = SimpleNamespace(
        number=80 if protocol == "tcp" else 53,
        state="open",
        reason="response",
        service=service,
        get_service=lambda: service,
    )
    host = SimpleNamespace(
        ipv4="192.0.2.1",
        ipv6=None,
        state="up",
        reason="response",
        hostnames=lambda: ["host.example"],
        tcp_ports=lambda: [port] if protocol == "tcp" else [],
        udp_ports=lambda: [port] if protocol == "udp" else [],
        all_scripts=lambda: [("host-script", "host details")],
    )
    timestamp = datetime(2026, 12, 4, tzinfo=UTC)
    result = SimpleNamespace(
        start_datetime=timestamp,
        end_datetime=timestamp,
        version="7.95",
        tolerant_errors=None,
        summary="Scan complete",
        exit_status="success",
        scanned_hosts=lambda: [host],
    )
    constructor = Mock()
    constructor.return_value.scan.return_value = result
    constructor.return_value.get_result.return_value = result
    monkeypatch.setattr("nmapthon2.NmapScanner", constructor)
    monkeypatch.setattr("nmapthon2.NmapAsyncScanner", constructor)
    monkeypatch.setattr(helpers, "which", lambda _: "/usr/bin/nmap")
    params = scan_network.ScanNetworkParams(
        ip_hostname="192.0.2.1",
        udp_scan=protocol == "udp",
        script="host-script" if with_script else None,
    )
    output = scan_network.nmap_scan(params, Mock(), Asset()).model_dump()
    emitted_host = output["hosts"][0]
    assert output["ip_hostname"] == params.ip_hostname
    assert emitted_host["ip"] == "192.0.2.1"
    assert emitted_host["hostnames"] == [{"name": "host.example"}]
    assert emitted_host["scripts"] == (
        [{"name": "host-script", "output": "host details"}] if with_script else []
    )
    assert emitted_host[protocol]["ports"] == [
        {
            "port": port.number,
            "state": "open",
            "reason": "response",
            "cpe": "cpe:/a:example:server:1",
            "service": {
                "name": "example",
                "product": "Example Server",
                "scripts": [{"name": "port-script", "output": "port details"}],
            },
            "scripts": [{"name": "port-script", "output": "port details"}],
        }
    ]
    other_protocol = "udp" if protocol == "tcp" else "tcp"
    assert emitted_host[other_protocol]["ports"] == []
