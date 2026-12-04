**Unreleased**

* Convert NMAP Scanner to the SOAR SDK. The `scan network` action retains its target, host, port, service, and scan-summary fields.
* Preserve asset IP and port validation, scan summary metadata and summaries on result-processing failures, and NSE/CPE details in scan results.
* Keep the resolved Nmap executable separate from scan options so connectivity, TCP, and UDP scans can launch correctly.
* Preserve original scan parameters on failures and accept URL targets containing userinfo.
* Replace the custom scan renderer with the native SOAR table and indicator action menus, including host, TCP/UDP, service, CPE, and NSE columns. Saved legacy results no longer pass through the typed custom-view parser.
