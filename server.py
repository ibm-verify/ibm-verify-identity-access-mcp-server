#!/usr/bin/env python3
"""
Development shim — delegates to the installable package entry point.

Start with ``python -m ibm_verify_identity_access_mcp_server`` after running ``pip install -e .``.
"""

from ibm_verify_identity_access_mcp_server.server import main

main()
