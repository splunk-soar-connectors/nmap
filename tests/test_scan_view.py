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

"""Exercise the SDK-decorated renderer with saved action results."""

import json

import pytest
from bs4 import BeautifulSoup
from soar_sdk.action_results import ActionResult

from src.actions import scan_network


def host(ip, tcp=(), udp=()):
    def ports(numbers):
        return [
            {
                "port": n,
                "state": "open",
                "reason": "response",
                "scripts": [],
                "cpe": f"cpe:{n}",
            }
            for n in numbers
        ]

    # Legacy results omit host.scripts when NSE was not requested.
    return {
        "ip": ip,
        "state": "up",
        "reason": "response",
        "addrtype": "ipv4",
        "hostnames": [{"name": f"{ip}.example"}],
        "tcp": {"ports": ports(tcp)},
        "udp": {"ports": ports(udp)},
    }


def result(target, *data):
    saved = ActionResult(True, "", param={"ip_hostname": target})
    for item in data:
        saved.add_data(item)
    return saved


def render(*runs):
    context = dict(
        QS={}, container=42, app=1, no_connection=False, google_maps_key=False
    )
    app_runs = [
        ({"total_objects": len(run), "total_objects_successful": len(run)}, list(run))
        for run in runs
    ]
    html = scan_network.render_scan_network("nmap_scan", app_runs, context)
    assert context["prerender"] is True
    assert "View Function Error" not in html
    assert "Data parsing failed" not in html
    assert "Template Rendering Failed" not in html
    soup = BeautifulSoup(html, "html.parser")
    assert soup.select_one(".nmap-scanner-network") is not None
    return html, soup


@pytest.mark.parametrize("sdk_payload", [False, True])
def test_multiple_hosts_and_ports_stay_grouped(sdk_payload):
    data = {
        "hosts": [
            host("192.0.2.1", tcp=[22, 80], udp=[53]),
            host("192.0.2.2", tcp=[443], udp=[161, 162]),
        ]
    }
    if sdk_payload:
        data["ip_hostname"] = "192.0.2.0/24"
        for item in data["hosts"]:
            item["scripts"] = []
    _, soup = render([result("192.0.2.0/24", data)])
    sections = soup.select(".nmap-host")
    assert len(sections) == 2
    assert "192.0.2.1" in sections[0].h4.get_text()
    assert "192.0.2.2" in sections[1].h4.get_text()
    for section, expected in zip(
        sections, [[["22", "80"], ["53"]], [["443"], ["161", "162"]]], strict=True
    ):
        actual = [
            [row.find("td").get_text(strip=True) for row in table.select("tbody tr")]
            for table in section.select("table")
        ]
        assert actual == expected


def test_saved_parameters_align_across_data_objects_and_app_runs():
    first = result("first.example", {"hosts": []}, {"hosts": []})
    second = result("second.example", {"hosts": []})
    _, soup = render([first], [second])
    assert [
        h.get_text(" ", strip=True) for h in soup.select(".nmap-scanner-network h3")
    ] == ["Scan: first.example", "Scan: first.example", "Scan: second.example"]
    assert soup.get_text().count("No host data returned.") == 3


def test_no_data_result_renders_an_informative_empty_view():
    html, _ = render([result("empty.example")])
    assert "No scan data available" in html


def test_scripts_cpes_and_indicator_payloads_are_escaped():
    name = "host'\"<&.example"
    data = {"hosts": [host("192.0.2.1", tcp=[80])]}
    h = data["hosts"][0]
    h["hostnames"] = [{"name": name}]
    h["scripts"] = [{"name": "host-script", "output": "<script>alert(1)</script>"}]
    h["tcp"]["ports"][0]["scripts"] = [{"name": "http-title", "output": "port details"}]
    html, soup = render([result("https://example.com/path", data)])
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html
    assert "host-script" in html
    assert "port details" in html
    assert "cpe:80" in html
    payloads = []
    for anchor in soup.select(".nmap-scanner-network a[onclick]"):
        raw = anchor["onclick"].removeprefix("context_menu(this, ")
        payload, end = json.JSONDecoder().raw_decode(raw)
        assert raw[end:] == ", 0, 42, null, false);"
        payloads.extend(payload)
    assert {"contains": ["host name"], "value": name} in payloads
    assert {"contains": ["url"], "value": "https://example.com/path"} in payloads
    assert {"contains": ["port"], "value": 80} in payloads
    assert soup.select_one("pre").get_text() == "<script>alert(1)</script>"
