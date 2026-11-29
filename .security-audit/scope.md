# Security audit scope: inventory-agent

- **Audited by:** Claude Sonnet 5.5 (AI review, run from a Claude Code session) · **Date:** 2026-11-29 · **Commit:** 7672de1 (master)
- **Purpose and users:** Lightweight C++ inventory agent for Linux and FreeBSD, compatible with OCS Inventory NG and GLPI. It collects hardware, OS, network, software, user and process data and sends it to an inventory server over HTTP(S), or saves it as XML. Run by administrators on endpoints, one-shot or as a daemon.
- **Stack:** C++11 (about 8,300 lines of project code), C (vendored: CivetWeb 1.16, edid-decode, TinyXML2 10.0.0), OpenSSL, zlib, Makefile, systemd unit, GitHub Actions (build, sanitizers, CodeQL).
- **Exposure:** Not asked: assumed internal network (agents on managed endpoints). The daemon's web server listens on all interfaces by default, so exposure follows the host's network.
- **Data handled:** Hardware serial numbers, MAC and IP addresses, host names, user names, running processes, installed software, and (in the one-shot or `--server` mode) the inventory server credentials.
- **Countries and sectors:** Not stated. The user wrote in Italian; the project's author is in Italy, so GDPR may apply to user names and process lists. Flag only, to check with whoever is responsible for data protection.
- **Authorisation confirmed by:** The user (stated), 2026-11-29. The user asked for the audit and for write access to the repository, which belongs to the user's account. No separate yes/no question was asked.
- **In scope:** All project code at the root, `backends/`, `http/`, `contrib/`, `.github/`, `Makefile`, `setup.sh`, `test/`, and the choice and version of the vendored libraries.
- **Out of scope:** The internals of `libs/civetweb-1.16` and `libs/tinyxml2` (only version and known advisories were checked), `edid-decode.c` and `pnp_ids.h` (third-party, skimmed for input handling only), the inventory servers (GLPI, OCS Inventory NG).
- **Repository:** public. Register committed: yes, on the branch `security-audit`, because the user asked for the analysis to be written into the repository. **Warning:** a public register is a map of the weaknesses. The owner decided on 2026-11-29 that this is acceptable because the branch and pull request are public anyway.
- **Connectors and consent:** GitHub used only to read and push this repository, as the user asked. No code or findings sent to any other service. Two public web searches for advisories on the vendored libraries (CivetWeb, TinyXML2); no code or findings were sent in them.
- **Gate:** default (no open Critical or High; every Medium fixed or approved risk). Approver: Product Owner.
- **Coverage:** **Reduced.** None of the scanners (gitleaks, semgrep, trivy, cppcheck, flawfinder, checkov, osv-scanner) was installed and package installs are refused in this environment. Secrets, code, dependencies, infrastructure and CI were all covered by AI review alone: a manual read of the hotspots, a grep for risky calls and secret patterns, and public advisories for the vendored libraries. Re-run with real scanners (see SEC-015 and `.github/workflows/codeql-analysis.yml`, which already runs CodeQL on C++) to close this gap.

## Attack surface map

**Entry points**
- Embedded CivetWeb server (daemon mode, default port 62354, plain HTTP, all IPv4 interfaces): `/`, `/now`, `/status`, `/info`, `/site.css`.
- Command line (`--server`, `--local`, `--conf`, `--no-ssl-check`, `--agent-string`, `--logger`).
- Configuration file (key = value; `server`, `no_ssl_check`, `httpd-port`, `httpd-trust`, `schedule_interval`).
- Replies of the inventory server (HTTP headers, chunked body, optional zlib, XML parsed by TinyXML2).
- Local system data read by the agent: `/proc`, `/sys` (DMI, EDID), output of `dmidecode`, `lshw`, `rpm`, `df`, `find`.

**Authentication**
- To the inventory server: HTTP Basic, user and password taken from the server URL.
- To the agent's web server: none. `/now` is limited by source IP (loopback, `httpd-trust`, the configured server's address).

**Authorisation:** source-IP check in `IsTrusted()` only.

**Data stores and external calls:** XML output file (`--local`), configuration file (also rewritten on exit), syslog or stderr. Outbound: HTTP(S) to the inventory server, DNS lookups.

**AI features:** none.

**Infrastructure and CI:** `contrib/inventory-agent.service` (root, no sandbox), `Makefile`, `setup.sh` (legacy ThinStation helper), GitHub Actions: build, no-webserver build, sanitizer build (ASan/UBSan), CodeQL.

**Size:** about 8,300 lines of project C++; vendored code in `libs/` and `edid-decode.c` not counted.

## Hotspots reviewed

1. Embedded web server and its trust check (`WebServer.cpp`, `AgentService.cpp`).
2. HTTP client, URL parser, TLS socket (`http/*`).
3. Credential handling: URL, command line, logs, configuration file.
4. Output file handling (`--local`, `Configuration::Save`).
5. Command execution (`Support.cpp`, `VolumeRoster.cpp`, `Softwares.cpp`, `Screens.cpp`, backends).
6. Parsers of local data (`ProcReader`, EDID, `NetworkInterface`) and of server replies (`ZLibCompressor`, `XML`).
7. Service unit, build flags and CI workflows.

Reviewed and found sound: TLS verification (peer and hostname or IP checks, double check after the handshake); response body and zlib limits (64 MiB); chunked decoding; URL parsing with credentials and IPv6; `Configuration::Save` creating new files with mode 0600; daemonisation (stdio to /dev/null); no `sprintf`, `strcpy`, `gets` or `%s` scanf in project code; sanitizer builds in CI.
