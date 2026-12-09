**Unreleased**

* Convert NMAP Scanner to the SOAR SDK. The `scan network` action retains its target, host, port, service, and scan-summary fields.
* Preserve asset IP and port validation, scan summary metadata and summaries on result-processing failures, and NSE/CPE details in scan results.
* Keep the resolved Nmap executable separate from scan options so connectivity, TCP, and UDP scans can launch correctly.
* Accept URL targets containing userinfo.
* Render grouped hosts and TCP/UDP ports with an SDK custom view, preserving host-to-port relationships and indicator menus. Support saved legacy results using aligned action parameters and a compatible view model.
* Upgrade Splunk SOAR SDK to 10.0.0. The supported Python runtimes are now 3.13 and 3.15; Python 3.14 is no longer supported by this SDK version.
