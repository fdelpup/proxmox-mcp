# Configuration

## Proxmox API token and permissions

In the Proxmox VE web UI, create a dedicated user such as `auditor@pve` under **Datacenter → Permissions → Users**. Under **API Tokens**, add a token such as `mcp` for that user, enable **Privilege Separation**, and set an expiration suitable for your deployment. Proxmox displays the secret when it creates the token. Save it in your private credential file.

Under **Datacenter → Permissions**, assign the built-in `PVEAuditor` role to the user and separately to the token. Assign it on the ACL paths needed for the operation. Use propagation where child resources are in scope. A propagated assignment at `/` gives broad cluster visibility and is appropriate only when you intend to audit the whole cluster. With privilege separation, the token's effective rights are the intersection of the user's rights and the token's ACLs.

Typical reads depend on `Sys.Audit` for node and system information, `VM.Audit` for guests, `Datastore.Audit` for storage and backup content, and `SDN.Audit` for SDN. Pool and mapping visibility can also depend on `Pool.Audit` and `Mapping.Audit`. Available roles and privileges depend on the Proxmox version. Use the rights shown in the [Proxmox API viewer](https://pve.proxmox.com/pve-docs/api-viewer/) for each route. Keep the account read-only when a route returns 403 and interpret that section as unavailable. See the [Proxmox user management guide](https://github.com/proxmox/pve-docs/blob/master/pveum.adoc).

## Private environment file

From the checkout on a POSIX shell, create the directory and copy the template without replacing any existing credential file.

```sh
umask 077
mkdir -p "$HOME/.config/proxmox-mcp"
chmod 700 "$HOME/.config/proxmox-mcp"
if [ ! -e "$HOME/.config/proxmox-mcp/proxmox.env" ] &&
   [ ! -L "$HOME/.config/proxmox-mcp/proxmox.env" ]; then
  install -m 600 .env.example "$HOME/.config/proxmox-mcp/proxmox.env"
fi
chmod 600 "$HOME/.config/proxmox-mcp/proxmox.env"
```

Edit the file locally. Enter the HTTPS API origin, a token ID in the form `user@realm!token`, and the UUIDv4 token secret issued by Proxmox. The sample URL uses a reserved example name. Node.js loads this file when started with `--env-file`. The application itself reads the process environment. Keep actual secrets out of shell commands, MCP configuration files, reports and Git. Check for inherited values because Node.js gives already-exported environment variables precedence over the file.

Use a hostname that matches the Proxmox certificate. For an internal CA, set `NODE_EXTRA_CA_CERTS=/path/to/proxmox-ca.pem` in the launch environment before Node.js starts. With Codex TOML, put `NODE_EXTRA_CA_CERTS` in `[mcp_servers.proxmox.env]`. Keep the CA setting out of the Node `--env-file`, since Node.js loads extra CA certificates before processing that file. TLS validation is required. Node's environment-proxy mode is rejected by the server.

| Setting | Default | Accepted values |
| --- | --- | --- |
| `PROXMOX_URL` | Required | HTTPS host with optional port, optional `/api2/json` and optional trailing slash. |
| `PROXMOX_TOKEN_ID` | Required | `user@realm!token`. |
| `PROXMOX_TOKEN_SECRET` | Required | UUIDv4 from Proxmox. |
| `PROXMOX_TIMEOUT_MS` | `5000` | 100–15000 ms per HTTP attempt. |
| `LOG_LEVEL` | `error` | `silent`, `error` or `info`. |
| `PROXMOX_CONCURRENCY` | `4` | 1–4 simultaneous API requests. |
| `PROXMOX_RATE` | `5` | 1–10 request starts per second after the burst. |
| `PROXMOX_BURST` | `10` | 1–20 initial token-bucket permits. |
| `PROXMOX_QUEUE` | `32` | 1–64 queued requests. |
| `PROXMOX_SIMPLE_MS` | `15000` | 100–30000 ms per simple tool call. |
| `PROXMOX_COMPOUND_MS` | `90000` | 100–120000 ms per compound tool call. |
| `PROXMOX_REQUEST_BUDGET` | `150` | 1–200 upstream attempts charged per tool call. |
| `PROXMOX_OUTPUT_BYTES` | `2097152` | 4096–4194304 bytes per successful MCP response. |

## STDIO clients

Use an absolute Node.js executable as the command and pass the private env-file option and compiled entry point as two arguments. The server reads JSON-RPC on stdin and writes responses on stdout. Diagnostics go to stderr. Configure the client to allow enough time for the longest tool calls you plan to use.

For clients using an `mcpServers` JSON configuration, the equivalent launch definition is:

```json
{
  "mcpServers": {
    "proxmox": {
      "command": "/path/to/node",
      "args": [
        "--env-file=/path/to/private/proxmox.env",
        "/path/to/proxmox-mcp/dist/index.js"
      ]
    }
  }
}
```

Alternatively, in Codex CLI's user configuration:

```toml
[mcp_servers.proxmox]
command = "/path/to/node"
args = ["--env-file=/path/to/private/proxmox.env", "/path/to/proxmox-mcp/dist/index.js"]
tool_timeout_sec = 120
```

See the [Codex CLI MCP guide](https://learn.chatgpt.com/docs/extend/mcp?surface=cli).
