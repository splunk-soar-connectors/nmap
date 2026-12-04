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

"""Scan failure contracts, URL normalization, and indicator menus."""

import json
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from nmapthon2.exceptions import NmapScanError
from soar_sdk.views.template_renderer import JinjaTemplateRenderer

from src import helpers
from src.app import Asset, app
from src.actions import scan_network


@pytest.mark.parametrize(
    "stage, expected",
    [
        ("empty_target", "must not be empty"),
        ("bad_url", "extract a hostname"),
        ("bad_ports", "Port list"),
        ("missing_binary", "install Nmap"),
        ("constructor", "constructor failed"),
        ("scan", "process failed"),
        ("udp_wait", "wait failed"),
        ("udp_incomplete", "UDP did not finish"),
        ("udp_result", "result failed"),
    ],
)
def test_failure_keeps_original_parameters(monkeypatch, stage, expected):
    original = {
        "ip_hostname": "  https://user:password@example.com/path  ",  # pragma: allowlist secret
        "portlist": "80,443",
        "udp_scan": stage.startswith("udp_"),
        "script": "dns-brute",
        "script_args": "dns-brute.domain=example.com",
    }
    if stage == "empty_target":
        original["ip_hostname"] = " "
    elif stage == "bad_url":
        original["ip_hostname"] = "https:///path"
    elif stage == "bad_ports":
        original["portlist"] = "0"
    monkeypatch.setattr(
        helpers,
        "which",
        lambda _: None if stage == "missing_binary" else "/usr/bin/nmap",
    )
    constructor = Mock()
    monkeypatch.setattr("nmapthon2.NmapScanner", constructor)
    monkeypatch.setattr("nmapthon2.NmapAsyncScanner", constructor)
    scanner = constructor.return_value
    if stage == "constructor":
        constructor.side_effect = RuntimeError("constructor failed")
    elif stage == "scan":
        scanner.scan.side_effect = NmapScanError("process failed")
    elif stage == "udp_wait":
        scanner.wait.side_effect = RuntimeError("wait failed")
    elif stage == "udp_incomplete":
        scanner.finished.return_value = False
        scanner._stored_error_buffer = "UDP did not finish"
    elif stage == "udp_result":
        scanner.get_result.side_effect = RuntimeError("result failed")
    add_result = Mock()
    monkeypatch.setattr(app.actions_manager, "add_result", add_result)
    params = scan_network.ScanNetworkParams(**original)
    assert app.get_actions()["nmap_scan"](params, soar=Mock(), asset=Asset()) is False
    emitted = add_result.call_args.args[0]
    assert emitted.get_param() == original
    assert expected in emitted.get_message()
    assert params.model_dump() == original
    if stage in {"empty_target", "bad_url", "bad_ports", "missing_binary"}:
        constructor.assert_not_called()


@pytest.mark.parametrize(
    "url, host, arguments",
    [
        (
            "https://user:password@example.com:8443/path",  # pragma: allowlist secret
            "example.com",
            "",
        ),
        ("https://user@example.com/path", "example.com", ""),
        (
            "https://user:password@[2001:db8::1]:8443/path",  # pragma: allowlist secret
            "2001:db8::1",
            "-6",
        ),
    ],
)
def test_url_userinfo_is_ignored_when_extracting_target(
    monkeypatch, url, host, arguments
):
    timestamp = datetime(2026, 12, 4, tzinfo=UTC)
    result = SimpleNamespace(
        start_datetime=timestamp,
        end_datetime=timestamp,
        version="7.95",
        tolerant_errors=None,
        summary="Scan complete",
        exit_status="success",
        scanned_hosts=lambda: [],
    )
    constructor = Mock()
    constructor.return_value.scan.return_value = result
    monkeypatch.setattr("nmapthon2.NmapScanner", constructor)
    monkeypatch.setattr(helpers, "which", lambda _: "/usr/bin/nmap")
    params = scan_network.ScanNetworkParams(ip_hostname=url)
    output = scan_network.nmap_scan(params, Mock(), Asset())
    assert isinstance(output, scan_network.ScanNetworkOutput)
    assert output.ip_hostname == url
    assert params.ip_hostname == url
    constructor.return_value.scan.assert_called_once_with(
        targets=host, ports=None, arguments=arguments
    )


class AnchorParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.handlers = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and "onclick" in attrs:
            self.handlers.append(attrs["onclick"])


@pytest.mark.parametrize(
    "target, cef_type",
    [
        ("192.0.2.1", "ip"),
        ("192.0.2.0/24", "ip"),
        ("example.com", "host name"),
        ("https://example.com/path", "url"),
    ],
)
def test_indicator_menus_include_values_types_and_container(target, cef_type):
    hostname = "host'\"<&.example"
    output = scan_network.ScanNetworkOutput(
        ip_hostname=target,
        hosts=[
            {
                "ip": "192.0.2.1",
                "state": "up",
                "scripts": [],
                "hostnames": [{"name": hostname}],
                "tcp": {"ports": [{"port": 80, "scripts": []}]},
                "udp": {"ports": [{"port": 53, "scripts": []}]},
            }
        ],
    )
    renderer = JinjaTemplateRenderer(
        str(Path(__file__).resolve().parents[1] / "templates")
    )
    rendered = renderer.render_template(
        "nmap_scan.html",
        {
            "container": 42,
            **scan_network.render_scan_network.__wrapped__([output]),
        },
    )
    parser = AnchorParser()
    parser.feed(rendered)
    values = []
    for handler in parser.handlers:
        payload, end = json.JSONDecoder().raw_decode(
            handler.removeprefix("context_menu(this, ")
        )
        assert (
            handler.removeprefix("context_menu(this, ")[end:]
            == ", 0, 42, null, false);"
        )
        values.extend(payload)
    assert values == [
        {"contains": [cef_type], "value": target},
        {"contains": ["ip"], "value": "192.0.2.1"},
        {"contains": ["host name"], "value": hostname},
        {"contains": ["port"], "value": 80},
        {"contains": ["port"], "value": 53},
    ]
    assert hostname not in rendered
