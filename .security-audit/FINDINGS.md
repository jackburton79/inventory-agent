# Security findings: inventory-agent

Last run R1 · commit 7672de1 · 2026-11-29 · Gate: **FAILED** (open Medium findings: fix or approved risk needed) · Coverage: **Reduced** (no scanner could be installed; every category was reviewed by hand only)

| | Critical | High | Medium | Low | Info |
|---|---|---|---|---|---|
| Open | 0 | 0 | 4 | 11 | 1 |

## Open

### SEC-001 · Medium · Bundled CivetWeb 1.16 is listed as affected by CVE-2025-55763; the fix commit that was readable is not reachable in this build, a second one was not checked

- **Where:** libs/civetweb-1.16 (civetweb)
- **Category:** A03:2025 · CWE-122 · Confidence: Needs check
- **Found by:** AI review and public advisories
- **What's wrong:** libs/civetweb-1.16 is vendored upstream 1.16 (CIVETWEB_VERSION "1.16"). CVE-2025-55763 (versions 1.14 to 1.16, public exploit) was fixed by two upstream commits, 76e222b and d5321963. 76e222b changes handle_request step 12 (redirect of a directory URI without trailing slash), replacing unbounded strcat calls on the query string; the vendored civetweb.c still has the unbounded strcat (line 15242 onward). That step is only reached after step 9b, which answers 404 and returns when no document_root is configured. WebServer::Start passes only listening_ports and ssl_certificate, so the agent has no document_root and this path is not reachable. Commit d5321963 could not be read (fetch refused), so a second reachable flaw is not excluded. CVE-2025-9648 (form handler) is not reachable (no form handler registered). The HTTP/2 use-after-free (CVE-2026-124040) needs USE_HTTP2, which the Makefile does not define.
- **Impact:** If a second flaw is reachable, a network attacker could crash the agent or run code as root (see SEC-002 and SEC-006 for exposure). With only the first commit reviewed, the known issue is not exploitable in this build.
- **How to fix:** Read upstream commit d5321963 and check it against libs/civetweb-1.16/src/civetweb.c; if it touches reachable code, or to be safe, update libs/civetweb to a release containing both fixes. Lowest-cost mitigation: httpd-port = 0, or build with WEBSERVER=0. Rating changed from High after review on 2026-11-29: base High, one level up for the public exploit, two levels down because the readable fix is unreachable without a document_root and the exposure is normally internal.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-002 · Medium · Web server is on by default, listens on all interfaces over plain HTTP, and /now is a state-changing GET authorised by source IP only

- **Where:** WebServer.cpp:136 (WebServer::Start), WebServer.cpp:257 (WebServer::NowHandler)
- **Category:** A06:2025 · CWE-306 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** AgentService::_WebServerPort() returns 62354 when httpd-port is unset. WebServer::Start passes only listening_ports=<port> (no bind address), so CivetWeb binds all IPv4 interfaces. WEB_USE_SSL is not defined anywhere in the build, so the server is always plain HTTP and the empty certificate file is unused. /status and /info need no authorisation and return agent version, state and last inventory times. /now triggers an inventory on a GET request and is allowed for 127.0.0.1, ::1, the httpd-trust list and the configured server's IP. A web page opened in a browser on a trusted host (for example the local machine) can trigger it with an image or fetch request (CSRF); ScheduleInventory limits this to one run a minute.
- **Impact:** Anyone on the network can fingerprint the agent (version, timing) and talk to the CivetWeb parser (see SEC-001). Local web pages can force inventories and so load the machine and the inventory server.
- **How to fix:** Bind to 127.0.0.1 by default (listening_ports=127.0.0.1:62354) and make a remote bind an explicit option. Change /now to POST with a shared-secret token header, or drop IP-based trust. Return 403 for untrusted callers instead of 200. Consider restricting /info and /status the same way.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-003 · Medium · Basic-auth credentials and the full inventory are sent in clear text when the server URL is http://

- **Where:** Inventory.cpp:266 (Inventory::Send)
- **Category:** A04:2025 · CWE-319 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** Inventory::Send adds an Authorization: Basic header whenever the URL contains a user name, whatever the scheme. SocketGetter picks a plain socket for http://. Nothing warns or refuses. The inventory contains serial numbers, MAC and IP addresses, user names, running processes and the installed software list.
- **Impact:** Anyone on the path between agent and inventory server can read the server password and the full hardware and software inventory, and can alter it.
- **How to fix:** Refuse to send credentials unless the scheme is https (error out, or require an explicit allow_insecure_auth option). Log a warning when the agent talks to the server over plain http.
- **Compliance:** Personal data: user names and process lists may be personal data (GDPR if used in the EU); check with whoever owns data protection
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-004 · Medium · Server password is visible in the process list and in debug logs

- **Where:** main.cpp:151 (HandleArgs), Inventory.cpp:230 (Inventory::Send)
- **Category:** A04:2025 · CWE-214 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** The documented way to authenticate is --server https://user:password@host/... (README and --help). Command-line arguments are readable by every local user through /proc/<pid>/cmdline or ps. Inventory::Send logs the complete server URL, password included, at LOG_DEBUG (syslog when run as a daemon, or when -v is used).
- **Impact:** Any local user can read the inventory server credentials from the process list while the agent runs. Verbose logs spread the password to syslog and log collectors.
- **How to fix:** Read credentials from the configuration file (mode 0600) or a credentials file and document that as the preferred route; keep --server user:pass@ only as a discouraged option, and overwrite argv after parsing. Mask the password before logging any URL (log scheme, host and path only).
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-005 · Low · --local writes the inventory with fopen() as the current user: follows symlinks and is world-readable

- **Where:** Inventory.cpp:210 (Inventory::Save)
- **Category:** A02:2025 · CWE-59 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** TinyXML2's SaveFile opens the path with fopen("w"): it follows a symlink at the final path component and creates the file with mode 0666 minus umask (normally 0644). The README example saves to /var/tmp/ (a shared sticky directory) and the file name is predictable: <system uuid or MAC>-<BIOS date>-00-00-00.xml. Modern Linux kernels block following such links through fs.protected_symlinks, which is why this is rated Low; FreeBSD (a supported platform) and older kernels have no such protection.
- **Impact:** A local user could pre-create a link at the predictable name so the agent, if run as root, overwrites an arbitrary file; other users can read the saved inventory.
- **How to fix:** Open the output with open(O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600) and write through the descriptor (or write to a temporary file in the same directory and rename). Change the README example to a root-owned directory.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-006 · Low · systemd unit runs the network-facing agent as root with no sandboxing

- **Where:** contrib/inventory-agent.service:6 ([Service])
- **Category:** A02:2025 · CWE-250 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** The unit has no User=, NoNewPrivileges, ProtectSystem, ProtectHome, PrivateTmp, RestrictAddressFamilies, CapabilityBoundingSet or similar. Together with the default-on web server this puts an unauthenticated HTTP listener in a root process. Type=forking is used without PIDFile=.
- **Impact:** Any memory-safety bug in the web server or parsers (see SEC-001) runs with full root rights.
- **How to fix:** Add hardening directives (NoNewPrivileges=yes, ProtectSystem=strict, ProtectHome=yes, PrivateTmp=yes, RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK, a limited CapabilityBoundingSet that still allows reading DMI data) and, longer term, split the web listener from the collector.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-007 · Low · Build does not enable compiler or linker hardening

- **Where:** Makefile:45 (CXXFLAGS)
- **Category:** A02:2025 · CWE-693 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** The Makefile uses -Os and --gc-sections only: no -fstack-protector-strong, -D_FORTIFY_SOURCE=2, -fPIE/-pie, -Wl,-z,relro,-z,now or -fstack-clash-protection. The agent is a root daemon with a network parser. (The CI sanitizer job is a good practice and is not affected.)
- **Impact:** Memory-corruption bugs are easier to exploit than necessary.
- **How to fix:** Add the flags behind a HARDEN=1 default (with an opt-out for embedded targets that cannot use them).
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-008 · Low · HTTP client reads header lines and header count without a limit and without an overall deadline

- **Where:** http/HTTP.cpp:342 (HTTP::_ReadLineFromSocket)
- **Category:** A10:2025 · CWE-770 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** _ReadLineFromSocket appends bytes until a newline, with no maximum line length, and Request() accepts any number of header lines. The 15 s socket timeout applies per read, so a server that keeps sending data (or sends it slowly) holds the agent for as long as it likes. The body is correctly capped at 64 MiB.
- **Impact:** A hostile or compromised inventory server, or an attacker on the path when TLS verification is off, can exhaust memory or hang the one-shot agent or the daemon's inventory thread.
- **How to fix:** Cap each line (for example 8 KiB), the number of headers (for example 100) and the total time of one request.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-009 · Low · Interface name is copied into ifr_name without a length check

- **Where:** NetworkInterface.cpp:323 (NetworkInterface::_DoRequest)
- **Category:** A10:2025 · CWE-120 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** ifr.ifr_name is IFNAMSIZ (16) bytes; fName.size() is not checked. Linux limits names to 15 characters, so this is not reachable today, but it is an unchecked stack copy. struct ifreq is also left uninitialised before the ioctl.
- **Impact:** Defence in depth: a longer name from another platform or a future code path would overflow a stack buffer.
- **How to fix:** Reject names of IFNAMSIZ or more, zero the struct first and use strncpy/snprintf.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-010 · Low · Helper programs are started through the shell by bare name, using PATH, while running as root

- **Where:** Support.cpp:48 (CommandStreamBuffer::open), Support.cpp:127 (CommandExists)
- **Category:** A08:2025 · CWE-426 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** dmidecode, lshw, rpm, find, df and type are run with popen()/system() and found through PATH. All command strings are literals, so there is no command injection. If the agent is started with an attacker-influenced PATH (sudo with preserved environment, a cron entry, a wrapper script), a fake binary runs as root.
- **Impact:** Local privilege escalation in misconfigured start-up environments.
- **How to fix:** Set a fixed PATH (setenv at start-up) or resolve absolute paths such as /usr/sbin/dmidecode, and replace popen with fork/execv where practical.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-011 · Low · TLS certificate checking can be switched off without any warning, and no minimum TLS version is set

- **Where:** http/SSLSocket.cpp:74 (SSLSocket::SSLSocket), http/SSLSocket.cpp:227 (SSLSocket::_SSLInit)
- **Category:** A04:2025 · CWE-295 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** Otherwise verification is done well (peer verification, hostname and IP matching, double check after the handshake). But no_ssl_check (config key or --no-ssl-check) silently disables chain and hostname checks, with nothing logged. The context does not call SSL_CTX_set_min_proto_version, so the floor depends on the system OpenSSL build.
- **Impact:** A forgotten test setting leaves production agents open to interception, with the password and inventory exposed.
- **How to fix:** Log a warning at every start and every send when no_ssl_check is true. Set SSL_CTX_set_min_proto_version(TLS1_2_VERSION).
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-012 · Low · Trust check does a blocking DNS lookup for every web request

- **Where:** WebServer.cpp:63 (IsTrusted)
- **Category:** A06:2025 · CWE-400 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** IsTrusted() resolves the inventory server name on each request to / and /now from an address that is not loopback or in httpd-trust. Anyone who can reach the port can force DNS lookups, tying up CivetWeb worker threads when DNS is slow. Anyone who controls the answers of that DNS name gets their address trusted. The error message uses strerror(errno) instead of gai_strerror.
- **Impact:** Resource exhaustion on the agent; trust that follows DNS rather than a fixed address.
- **How to fix:** Resolve once at start-up (and refresh on a timer in the scheduler thread), cache the result, and log with gai_strerror.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-013 · Low · Configuration file permissions are not checked, and the file is rewritten non-atomically

- **Where:** Configuration.cpp:56 (Configuration::Load), Configuration.cpp:114 (Configuration::Save)
- **Category:** A02:2025 · CWE-732 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** The configuration can hold the server URL with user and password. Save() creates a new file with mode 0600 (good), but Load() accepts a file of any mode and owner, and the contrib example gives no chmod advice. Save() runs at every exit and truncates then rewrites the file in place, so a crash or power loss mid-write can leave an empty file and lose the device ID and credentials.
- **Impact:** Credentials readable by other users if the file was created with default permissions; configuration loss on abrupt shutdown.
- **How to fix:** Warn (or refuse) when the file is group- or world-readable and contains a password. Write to a temporary file in the same directory with mode 0600 and rename() it over the original.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-014 · Low · GitHub Actions use mutable tags and the build workflow has no explicit token permissions

- **Where:** .github/workflows/ccpp.yml:9 (uses: actions/checkout), .github/workflows/ccpp.yml:1 (permissions)
- **Category:** A03:2025 · CWE-829 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** actions/checkout@v7 and github/codeql-action/*@v4 are pinned by tag, which can move. ccpp.yml has no permissions block, so the GITHUB_TOKEN gets the repository default. codeql-analysis.yml does set minimal permissions.
- **Impact:** A compromised upstream action tag would run in the build with the default token.
- **How to fix:** Pin actions to full commit SHAs (Dependabot can keep them current) and add `permissions: contents: read` to ccpp.yml.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-015 · Low · Vendored TinyXML2 10.0.0 has two reachable-assertion issues (CVE-2024-50614, CVE-2024-50615)

- **Where:** libs/tinyxml2 (tinyxml2)
- **Category:** A03:2025 · CWE-617 · Confidence: Confirmed
- **Found by:** AI review and public advisories
- **What's wrong:** libs/tinyxml2/tinyxml2.h defines version 10.0.0, which is affected through 10.0.0 with no upstream fix at the time of the audit. The crash is an assertion in XMLUtil::GetCharacterRef, which runs only in builds with TINYXML2_DEBUG assertions enabled; the release Makefile target does not enable them (DEBUG=1 builds do). The XML parsed comes from the inventory server reply. Rated Medium by the advisories, lowered two levels for the limited build condition and trusted source.
- **Impact:** A hostile server reply could stop a debug build of the agent.
- **How to fix:** Watch for a TinyXML2 release newer than 10.0.0 and update; do not ship DEBUG=1 builds.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

### SEC-016 · Info · Request URI from web clients is written to the log without sanitising control characters

- **Where:** WebServer.cpp:173 (WebServer::RootHandler)
- **Category:** A09:2025 · CWE-117 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** At debug level the attacker-controlled local_uri goes to syslog with a constant format string (no format-string bug). Control characters or very long URIs could clutter or forge log lines. Output is cut at 1024 bytes.
- **Impact:** Log forging at debug level only.
- **How to fix:** Escape or drop non-printable characters before logging client-supplied data.
- **Owner:** unassigned · **Ticket:** none · **First seen:** R1

## Fixed, awaiting verification

None.

## Accepted risks (with expiry dates)

None.

## False positives

None.

## Verified (closed)

None.

## Triage dismissals (for human review)

None.
