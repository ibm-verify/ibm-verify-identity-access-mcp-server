#!/usr/bin/env python3
"""
Development shim — delegates to the installable package entry point.

Use this file with ``uv run server.py`` during development.
When the package is installed (pip install), use the ``ibm-verify-identity-access-mcp-server`` console
script or ``python -m ibm_verify_identity_access_mcp_server`` instead.
"""

from ibm_verify_identity_access_mcp_server.server import main

main()
