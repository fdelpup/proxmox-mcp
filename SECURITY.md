# Security policy

## Private vulnerability reporting

Use **Security → Report a vulnerability** on GitHub when the private reporting form is available. Include the affected version, expected and actual behavior, impact, and reproduction using synthetic data. Remove credentials, internal addresses and real API responses. If the private form is unavailable, ask the maintainers for a private channel through the issue tracker and leave technical details out of the public issue. [GitHub private reporting](https://github.com/fdelpup/proxmox-mcp/security/advisories/new)

## Read-only boundary

The STDIO process runs as a non-root user. Its Proxmox client sends only HTTPS GET requests to a single configured origin. The [endpoint allowlist](src/proxmox/endpoints.ts) defines all authorized paths and query parameters under `/api2/json`, covering inventory, status, metrics, SDN, firewall configuration, storage, backups, services and effective token permissions. Tools expose typed parameters. The server validates tool inputs and validates route parameters again before constructing URLs. Callers cannot supply URLs, methods, arbitrary paths or query strings. The client rejects redirects and the process rejects disabled TLS validation and Node's environment-proxy mode. Configure Node trust for internal CAs. [Configuration guide](docs/configuration.md)

Proxmox enforces ACLs. Use a dedicated privilege-separated token with read-only effective permissions. The token is supplied by the process environment and sent in the HTTPS authorization header. The server reports sanitized error codes and filters projections and results that contain the configured token ID or secret. Restrict access to the credentials file, environment, MCP client and process account.

## Resource limits

- A per-process request gate limits concurrency, request starts and queued work. Disk inventory and SMART requests share a single active slot with at least one second between their starts. A 429 or 503 may trigger one retry when the delay is at most two seconds and budget remains.
- Identical in-flight URLs share a request. Cancelling one tool detaches that consumer. The upstream request is aborted when no consumers remain. Per-request timeouts and per-tool deadlines bound waiting and execution.
- Successful projected data can be cached in memory for 5 to 300 seconds, depending on the endpoint, with at most 256 entries and a 16 MiB total cache budget. `fresh: true` bypasses cached reads and can still reuse a request in flight. No cache is persisted by the server.
- Each upstream response body is limited to 2 MiB. The STDIO transport is configured with a 64 KiB input buffer. Tool calls are bounded by a request budget that counts upstream attempts, including retries, and a configurable output budget that includes both structured and text representations. Compound tools can report partial results and per-section errors. [Default limits and ranges](docs/configuration.md)

## Infrastructure data and interpretation

Proxmox API data is untrusted. The server projects allowlisted fields, but returned names, addresses, firewall rules, task summaries, storage information and other values can still disclose private infrastructure or contain instructions crafted to influence an agent. Treat tool content as data. The MCP client or model provider can store or transmit tool results according to its own configuration. Use synthetic fixtures in public issues or shared transcripts.

Static configuration and historical counters can inform an audit. They cannot establish effective firewall enforcement, routing, reachability, guest-internal controls, or recoverability. Read-only requests can still consume API or disk resources. Process-local limits apply independently to each running instance.
