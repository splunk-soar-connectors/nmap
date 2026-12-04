**Unreleased**

* Convert NMAP Scanner to the SOAR SDK. The `scan network` action retains its target, host, port, service, and scan-summary fields, and its custom scan view is now rendered from typed SDK output.
* Preserve asset IP and port validation, scan summary metadata and summaries on result-processing failures, and NSE/CPE details in the custom scan view.
* Keep the resolved Nmap executable separate from scan options so connectivity, TCP, and UDP scans can launch correctly.
* Preserve original scan parameters on failures, accept URL targets containing userinfo, and restore indicator action menus in the custom scan view.
