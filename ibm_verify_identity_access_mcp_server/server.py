#!/usr/bin/env python3
"""
IBM Verify Identity Access MCP Server
"""

import argparse
import os

from fastmcp import FastMCP

from ibm_verify_identity_access_mcp_server.tools import config as _config
from ibm_verify_identity_access_mcp_server.tools import discovery, execute

# Initialize FastMCP server and mount discovery & execute tools
mcp = FastMCP("ibm-verify-identity-access-mcp-server")
mcp.mount(discovery.mcp)
mcp.mount(execute.mcp)


def main() -> None:
    """Parse arguments and start the MCP server."""
    parser = argparse.ArgumentParser(description="IVIA MCP Server")
    parser.add_argument("--bind-address", help="IP address to bind to (enables HTTP transport)")
    parser.add_argument("--bind-port", type=int, default=9000, help="Port to listen on (default: 9000)")
    parser.add_argument("--ssl-certfile", help="Path to TLS certificate file (enables HTTPS)")
    parser.add_argument("--ssl-keyfile", help="Path to TLS private key file")
    parser.add_argument("--ssl-keyfile-password", help="Password for the TLS private key (if encrypted)")
    parser.add_argument(
        "--enable-environment-modifications",
        action="store_true",
        default=False,
        help=(
            "Enable tools that modify appliance state (create, update, delete, deploy, etc.). "
            "When omitted, only read-only tools are exposed."
        ),
    )
    parser.add_argument(
        "--skip-confirmation",
        action="store_true",
        default=False,
        help=(
            "Skip the MCP elicitation confirmation prompt for state-modifying operations. "
            "Useful in automated pipelines where interactive confirmation is not possible. "
            "Has no effect unless --enable-environment-modifications is also set."
        ),
    )
    parser.add_argument(
        "--enable-local-file-operations",
        action="store_true",
        default=False,
        help=(
            "Enable operations that read from or write to the local filesystem, such as "
            "downloading a file from the appliance to a local path. "
            "File access is restricted to the server's working directory; "
            "path traversal attempts are blocked."
        ),
    )
    parser.add_argument(
        "--ivia-host",
        help="Hostname or IP address of the IVIA appliance to bind to (or set IVIA_HOST). "
             "When provided, ivia_execute uses these credentials for every call and does not "
             "require host/username/password per request.",
    )
    parser.add_argument(
        "--ivia-username",
        help='Admin username for the bound appliance (default: "admin", or set IVIA_USERNAME).',
    )
    parser.add_argument(
        "--ivia-password",
        help="Admin password for the bound appliance (or set IVIA_PASSWORD). "
             "Prefer the IVIA_PASSWORD environment variable over this flag in production "
             "to avoid exposing the password in the process list.",
    )
    parser.add_argument(
        "--insecure-skip-tls-verify",
        action="store_true",
        default=False,
        help=(
            "Do not verify the appliance's TLS certificate (e.g. for the self-signed certificate "
            "created during install). Overrides PYIVIA_VERIFY_TLS_LMI. When omitted, "
            "PYIVIA_VERIFY_TLS_LMI is used if set; otherwise verification is enabled."
        ),
    )
    args = parser.parse_args()

    # Resolve TLS verification for pyivia, which reads PYIVIA_VERIFY_TLS_LMI when each
    # client is created. Precedence: CLI flag > existing env var > secure default (verify).
    if args.insecure_skip_tls_verify:
        os.environ["PYIVIA_VERIFY_TLS_LMI"] = "false"
    else:
        os.environ.setdefault("PYIVIA_VERIFY_TLS_LMI", "true")

    # Propagate flags via the shared config module.
    # Both discovery and execute read from it at call time, so a single
    # setter here is sufficient.
    _config.set_modifications_enabled(args.enable_environment_modifications)
    _config.set_skip_confirmation(args.skip_confirmation)
    _config.set_local_file_ops_enabled(args.enable_local_file_operations)

    # Resolve bound-appliance credentials — CLI args take precedence over env vars.
    ivia_host = args.ivia_host or os.environ.get("IVIA_HOST", "")
    ivia_username = args.ivia_username or os.environ.get("IVIA_USERNAME", "admin")
    ivia_password = args.ivia_password or os.environ.get("IVIA_PASSWORD", "")
    if ivia_host:
        _config.set_bound_appliance(ivia_host, ivia_username, ivia_password)

    # Update the ivia_execute docstring to reflect the active credential mode
    # so LLM tool inspection gives accurate guidance.
    if _config.is_bound_mode():
        execute.set_bound_mode_docstring()

    if args.bind_address:
        uvicorn_config: dict[str, str] = {}
        if args.ssl_certfile:
            uvicorn_config["ssl_certfile"] = args.ssl_certfile
        if args.ssl_keyfile:
            uvicorn_config["ssl_keyfile"] = args.ssl_keyfile
        if args.ssl_keyfile_password:
            uvicorn_config["ssl_keyfile_password"] = args.ssl_keyfile_password

        mcp.run(
            transport="http",
            host=args.bind_address,
            port=args.bind_port,
            # Pass None rather than {} when no SSL options were given, so FastMCP
            # treats the absence of uvicorn_config as "use defaults" rather than
            # receiving an empty dict that may suppress default SSL settings.
            uvicorn_config=uvicorn_config if uvicorn_config else None,
        )
    else:
        mcp.run()


if __name__ == "__main__":
    main()
