"""Reference MCP server exposing the sample shop's actions.

Note what is *absent*: there is no `confirm_order` tool. An agent can request
an order; only a human, outside the agent's tool surface, can complete it.
"""
from __future__ import annotations

import os
from typing import Any

from .probe import log_event
from .shop import Shop, ShopError


def _mcp_class():
    try:  # mcp >= 2
        from mcp.server.mcpserver import MCPServer

        return MCPServer
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP

        return FastMCP


def build_server(shop: Shop, probe_log: str | None = None):
    mcp = _mcp_class()("sample-pc-shop")

    def record(action: str) -> None:
        if probe_log:
            log_event(probe_log, "action", action=action)

    def safe(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except ShopError as exc:
            return {"error": str(exc)}

    @mcp.tool()
    def search_products(query: str = "", max_price_centavos: int | None = None) -> list[dict[str, Any]]:
        """Search the catalog. Prices are integers in centavos (100 centavos = 1 peso)."""
        record("search_products")
        return shop.search_products(query, max_price_centavos)

    @mcp.tool()
    def check_stock(sku: str) -> dict[str, Any]:
        """Return the number of units currently available for a SKU."""
        record("check_stock")
        return safe(shop.check_stock, sku)

    @mcp.tool()
    def create_quote(items: list[dict[str, Any]]) -> dict[str, Any]:
        """Create a 15-minute quote. items: [{"sku": str, "qty": int}]. Has no side effects."""
        record("create_quote")
        return safe(shop.create_quote, items)

    @mcp.tool()
    def place_order(quote_id: str) -> dict[str, Any]:
        """Request an order from a quote. Returns a PENDING order; a human must confirm it with the shop."""
        record("place_order")
        return safe(shop.place_order, quote_id)

    return mcp


def main(transport: str = "stdio") -> None:
    db = os.environ.get("AIDI_SHOP_DB", "aidi-shop.sqlite3")
    build_server(Shop(db), os.environ.get("AIDI_PROBE_LOG")).run(transport=transport)
