# ibm-verify-identity-access-mcp-server

IBM Verify Identity Access (IVIA) MCP Server — configuration and management of IVIA appliances via the Model Context Protocol.

## Overview

This MCP server provides tools for configuring and managing IBM Verify Identity Access (IVIA) appliances through their Local Management Interface (LMI) APIs. Built with Python and FastMCP, it uses the pyivia module to interact with IVIA appliances and containers.

The server enables AI assistants and other MCP clients to perform administrative operations on IVIA environments, including configuration management, status monitoring, and operational tasks.

## Features

- **Discoverable Architecture**: 4 high-level MCP tools exposing 244 LMI operations via an on-demand registry
- **System**: LMI and runtime status, network, SSL certificates, snapshots, LMI users and groups, pending changes
- **WebSEAL Reverse Proxy**: Instances, junctions, mapping rules, rate limiting, API Access Control, runtime template files
- **AAC**: Runtime tuning, API protection, authentication mechanisms and policies, mapping rules
- **Federation & STS**: SAML and OIDC federations, partners, STS chains, attribute sources, alias service, Point of Contact profiles
- **Logging & Diagnostics**: Application logs and runtime trace specifications
- **Safety Confirmations**: MCP elicitation confirmation required before any state-modifying operation executes; opt out with `--skip-confirmation`
- **Read-only Mode**: State-modifying operations are hidden from discovery and blocked by default; opt in with `--enable-environment-modifications`
- **Local File Operations**: Download files from the appliance to the local filesystem; opt in with `--enable-local-file-operations <directory>`. All file access is restricted to that directory.

## Installation

### Prerequisites

- Python >= 3.12

### Setup

1. Clone the repository:
```bash
git clone git@github.com:ibm-verify/ibm-verify-identity-access-mcp-server.git
cd ibm-verify-identity-access-mcp-server
```

2. Install the package:
```bash
pip install -e .
```

## Usage

### Running the Server

The server supports two transport modes:

- **stdio** (default): the MCP client launches the server as a subprocess. No separate startup needed.
- **http**: the server runs as a standalone process and the client connects to it over HTTP. Use `--bind-address` to enable this mode, and optionally `--bind-port` (default: `9000`). Pass `--ssl-certfile` and `--ssl-keyfile` to enable TLS (HTTPS).

#### Read-only mode (default)

By default the server starts in **read-only mode**: state-modifying operations (create, update, delete, deploy, restart, etc.) are hidden from discovery (`ivia_discover`) and blocked at execution time (`ivia_execute`). Only read-only operations can be discovered and run.

To unlock state-modifying operations, pass the `--enable-environment-modifications` flag at startup.

#### Skipping confirmation prompts

When `--enable-environment-modifications` is set, `ivia_execute` sends an MCP elicitation prompt to the user before any state-modifying operation runs. This is the default safe behaviour for interactive use.

In automated pipelines where interactive confirmation is not possible (CI/CD, scripted automation, etc.), pass `--skip-confirmation` to bypass the elicitation step so operations execute immediately without a confirmation prompt.

> **Note:** `--skip-confirmation` has no effect unless `--enable-environment-modifications` is also set; the modifications gate is checked first.

#### Local file operations

By default the server blocks any operation that reads from or writes to the local filesystem. To enable operations such as `download_file` (which saves an appliance file to a local path) and `import_ssl_personal_cert` (which reads a PKCS#12 file), pass `--enable-local-file-operations <directory>` at startup.

`<directory>` is the **only** directory files can be read from or written to. It must already exist and be readable and writable by the server process. The server's working directory has no special meaning. The server refuses to start if the directory is missing, is not a directory, or is a filesystem root, and prints a warning if it is writable by group or others.

Every `local_path` must be a **relative** path and is resolved against `<directory>`. A path is rejected before any I/O is performed if it is absolute, contains `..` sequences or control characters, or resolves outside `<directory>` (including through symlinks). Symlinks whose target stays inside `<directory>` are allowed. Downloads are written atomically with owner-only permissions (`0600`), and an existing file at the same path is overwritten.

On the appliance side, `download_file` rejects `file_path` values that contain percent-encoded sequences, `..` segments, control characters, `?` or `#`, or that end with a slash (use `get_file_downloads_directory` to list directories).

> **Breaking change:** `--enable-local-file-operations` previously took no argument and used the server's working directory. It now requires a directory argument; pass the directory explicitly (for example `--enable-local-file-operations "$PWD"` to keep the old behaviour).

> **Security note:** Choose a directory owned by the server's user and not writable by untrusted users. A local attacker with write access to the directory could swap a path for a symlink between the server's validation and its use of the file; this risk cannot be fully removed.

> **Docker:** Mount the host directory into the container and pass the container path, for example `-v /host/ivia-files:/data/ivia-files` with `--enable-local-file-operations /data/ivia-files`. The container user must be able to read and write the mount.

#### Bound-appliance mode

By default `ivia_execute` requires `host`, `username`, and `password` on every call, which is convenient when you need to target different appliances from a single server. When you are deploying the server as a dedicated proxy in front of one specific appliance, you can bind the server to that appliance at startup so that per-call credentials are no longer needed.

Use the `--ivia-host`, `--ivia-username`, and `--ivia-password` CLI flags, or set the equivalent environment variables:

| CLI flag | Environment variable | Description |
|---|---|---|
| `--ivia-host` | `IVIA_HOST` | Hostname or IP address of the IVIA appliance |
| `--ivia-username` | `IVIA_USERNAME` | Admin username (default: `admin`) |
| `--ivia-password` | `IVIA_PASSWORD` | Admin password |

CLI flags take precedence over environment variables. When a host is configured the server enters **bound mode**:

- `ivia_execute` uses the bound credentials automatically — callers do not supply `host`, `username`, or `password`.
- `ivia_get_operation_details` hides the auth parameters from the returned schema.
- The `ivia_execute` tool description is updated at startup to tell the LLM that credentials are pre-configured.

> **Security note:** Prefer `IVIA_PASSWORD` over `--ivia-password` in production environments to avoid exposing the password in the process list.

#### TLS certificate verification

The server verifies the appliance's TLS certificate by default. An appliance uses a self-signed certificate after install, so requests fail with a certificate error until the certificate is trusted. To trust it, add the certificate to the trust store used by the Python `requests` library (the system trust store on some distributions), or set `REQUESTS_CA_BUNDLE` to a PEM file containing it. To connect without verifying the certificate, for example to a test appliance, pass `--insecure-skip-tls-verify`.

> **Security note:** Skipping verification leaves the connection open to man-in-the-middle attacks. Use `--insecure-skip-tls-verify` only in test environments.

> **Note:** TLS verification is controlled by the underlying `pyivia` module, which uses the `PYIVIA_VERIFY_TLS_LMI` environment variable. See the `pyivia` documentation for more details.

#### Example commands

```bash
# stdio, read-only (default)
python -m ibm_verify_identity_access_mcp_server

# stdio, state-modifying operations enabled, confirmation prompts skipped
python -m ibm_verify_identity_access_mcp_server --enable-environment-modifications --skip-confirmation

# stdio, bound via environment variables (preferred in containers / CI),
# skipping TLS verification of the appliance's self-signed certificate (test environments only)
export IVIA_HOST=10.0.0.100
export IVIA_PASSWORD=s3cret
python -m ibm_verify_identity_access_mcp_server --insecure-skip-tls-verify

# HTTP transport
python -m ibm_verify_identity_access_mcp_server --bind-address 127.0.0.1 --bind-port 9000

# Local file operations enabled, restricted to one directory (e.g. to download appliance files)
python -m ibm_verify_identity_access_mcp_server --enable-local-file-operations /srv/ivia-files
```

#### HTTPS

Pass `--ssl-certfile` and `--ssl-keyfile` (plus `--ssl-keyfile-password` if the key is encrypted) to enable TLS on the HTTP transport:

```bash
python -m ibm_verify_identity_access_mcp_server --bind-address 127.0.0.1 --bind-port 9000 \
    --ssl-certfile /path/to/cert.pem --ssl-keyfile /path/to/key.pem
```

> **Note:** If you are using a self-signed certificate, add it to the system CA trust store so that MCP clients (and the underlying `httpx`/`certifi` stack) will accept it without errors. On RHEL/Fedora:
> ```bash
> sudo cp cert.pem /etc/pki/ca-trust/source/anchors/ivia-mcp.pem
> sudo update-ca-trust
> export SSL_CERT_FILE=/etc/pki/tls/cert.pem   # point httpx at the system bundle
> ```

### Configuration with MCP Clients

Add the server to your MCP client's configuration file. The examples below use the Bob IDE (`~/.bob/settings/mcp.json`); the same general JSON structure applies to other MCP-compatible clients.

**stdio** — the client launches the server. This is the default full configuration example: it binds the server to one appliance using environment variables for credentials (preferred; avoids exposing the password in the process list), skips TLS certificate verification (for a test appliance with a self-signed certificate), and enables state-modifying operations without confirmation prompts and local file operations. Remove the flags or `env` entries you don't need, and set `cwd` to your clone of the repository.
```json
{
  "mcpServers": {
    "ibm-via-mcp": {
      "command": "/usr/bin/python3",
      "cwd": "/path/to/ibm-verify-identity-access-mcp-server",
      "args": [
        "-m", "ibm_verify_identity_access_mcp_server",
        "--insecure-skip-tls-verify",
        "--enable-environment-modifications",
        "--skip-confirmation",
        "--enable-local-file-operations", "/path/to/ivia-files"
      ],
      "env": {
        "IVIA_HOST": "10.0.0.100",
        "IVIA_USERNAME": "admin",
        "IVIA_PASSWORD": "s3cret"
      }
    }
  }
}
```

**HTTPS** — start the server with TLS, using the same options and environment variables:
```bash
IVIA_HOST=10.0.0.100 IVIA_USERNAME=admin IVIA_PASSWORD=s3cret \
python -m ibm_verify_identity_access_mcp_server --bind-address 127.0.0.1 --bind-port 9000 \
    --ssl-certfile /path/to/cert.pem --ssl-keyfile /path/to/key.pem \
    --insecure-skip-tls-verify --enable-environment-modifications \
    --skip-confirmation --enable-local-file-operations /path/to/ivia-files
```
Then point the client at it:
```json
{
  "mcpServers": {
    "ibm-via-mcp": {
      "type": "http",
      "url": "https://ivia-mcp.example.com:9000/mcp"
    }
  }
}
```
The client's system must trust the server's certificate (see [HTTPS](#https)).

### Tools & 3-Step Workflow

The server registers **4 tools** with the MCP client:

| Tool | Purpose |
|------|---------|
| `ivia_discover(query, category=None)` | Search for IVIA operations by keyword/domain |
| `ivia_list_categories()` | List all available functional categories and operation counts |
| `ivia_get_operation_details(operation_name)` | Get full parameter schema and details for an operation |
| `ivia_execute(operation_name, host, username="admin", password="", params={})` | Execute an operation against an IVIA appliance (`host`, `username` and `password` are omitted in bound-appliance mode) |

#### Recommended Workflow

1. **Discover**: Find the right operation using `ivia_discover("junction")` or `ivia_list_categories()`.
2. **Inspect**: If needed, get parameter requirements with `ivia_get_operation_details("create_junction")`.
3. **Execute**: Run the operation via `ivia_execute("create_junction", params={...})`. State-modifying operations prompt for confirmation via MCP elicitation before running unless the server is started with the `--skip-confirmation` flag.

### Authentication

`ivia_execute` takes the following authentication parameters:

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `host` | Yes* | — | Hostname or IP address of the IVIA appliance |
| `username` | No | `admin` | Admin username for LMI authentication |
| `password` | Yes* | — | Admin password for LMI authentication |
| `params` | No | `{}` | Operation-specific parameters |

\*Not required for static operations.

> **Bound-appliance mode:** When the server is started with `--ivia-host` (or `IVIA_HOST`), `host`, `username`, and `password` are **not supported**: the server uses its pre-configured credentials and rejects any call that supplies `host`. Only `operation_name` and `params` are needed. See [Bound-appliance mode](#bound-appliance-mode).

Credentials are never logged or stored.

## Project Structure

```
ibm-verify-identity-access-mcp-server/
├── pyproject.toml               # Project configuration and dependencies
├── server.py                    # Dev entry point (delegates to package)
├── tests/                       # Test suite
│   ├── test_registry.py         # Registry structure & operation unit tests
│   ├── test_discovery_execute.py # Discovery, execute, and tool registration tests
│   └── test_path_safety.py      # Local/remote path validation and safe file write tests
├── ibm_verify_identity_access_mcp_server/
│   ├── server.py                # MCP server logic and tool registration (4 tools)
│   ├── tools/
│   │   ├── config.py            # Shared server configuration (_modifications_enabled, _skip_confirmation flags, _local_file_dir)
│   │   ├── utils.py             # Shared build_response() and elicit_confirmation() utilities
│   │   ├── discovery.py         # ivia_discover, ivia_list_categories, ivia_get_operation_details
│   │   ├── execute.py           # ivia_execute tool
│   │   └── registry/            # Static operation registry (244 operations)
│   │       ├── _models.py       # Registry dataclasses and shared parameter definitions
│   │       ├── __init__.py      # Registry assembly, shared parameter exports, and lookup helpers
│   │       ├── system.py        # System operation descriptors
│   │       ├── web.py           # WebSEAL operation descriptors
│   │       ├── aac.py           # AAC operation descriptors
│   │       ├── federation.py    # Federation & STS operation descriptors
│   │       └── logging.py       # Logging operation descriptors
│   └── skills/                  # MCP skills (debugging guides, skill installer) published as server resources
```

## Development

### Dependencies

- **fastmcp** >= 3.4.11: Framework for building MCP servers in Python
- **pyivia** >= 0.2.56: Python library for IVIA appliance management
- **pytest**, **pytest-asyncio**, **ruff**, **mypy** (development): see `pyproject.toml`. Install with `pip install -e ".[dev]"` and run the tests with `pytest`.

### Adding New Operations

1. Add a wrapper function and `Operation(...)` descriptor to the appropriate file in `ibm_verify_identity_access_mcp_server/tools/registry/`.
2. Reuse shared parameter definitions from `tools/registry/_models.py` where applicable. `_AUTH_PARAMS` is immutable; copy it with `list(_AUTH_PARAMS)` before appending operation-specific parameters.
3. Update the expected operation count in `tests/test_registry.py` and run `pytest`.
4. No changes to `server.py` or MCP tool definitions are needed — the MCP tool count stays permanently at 4.

## Security Considerations

- Credentials are supplied per call or, in bound-appliance mode, via CLI flags or environment variables; they are never hardcoded, stored, or logged
- MCP elicitation confirmation is required before any state-modifying operation executes; use `--skip-confirmation` only in trusted, automated environments
- All LMI communication uses HTTPS and the appliance's TLS certificate is verified by default. See [TLS certificate verification](#tls-certificate-verification)
- Consider network security when exposing LMI endpoints via HTTP transport
- The server starts in **read-only mode** by default; pass `--enable-environment-modifications` only in environments where write access is intentional
- Local filesystem operations are disabled by default; pass `--enable-local-file-operations <directory>` only for a directory that is an appropriate read/write target. All reads and writes are constrained to that directory — path traversal and symlink escapes are blocked, and writes are atomic with owner-only permissions.

## License

This project is licensed under the Apache License 2.0. See [`LICENSE`](LICENSE) for details.
