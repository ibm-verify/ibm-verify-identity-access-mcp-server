#!/usr/bin/env python3
"""
Development shim — delegates to the installable package entry point.

Prefer ``python -m ibm_verify_identity_access_mcp_server`` or the installed console scripts
(``ivia-mcp`` / ``ibm-verify-identity-access-mcp-server``) after running ``pip install -e .``.
"""

from ibm_verify_identity_access_mcp_server.server import main

main()
