"""Reference shop backend for the demo: a fictional refurbished-PC store.

Pure stdlib (sqlite3). It exists to show what a *safe* write action looks like:
an agent can search, check stock and request a quote, and it can *request* an
order, but only a human can confirm it, through a channel the agent has no
tool for (`aidi demo-confirm`).
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import time
from typing import Any

# Mirrors action_trust.policies.max_order_value_centavos in the example manifest.
MAX_ORDER_CENTAVOS = 5_000_000

CATALOG = [
    {"sku": "DT-I5-8G-256", "name": "Refurbished desktop, Core i5, 8 GB RAM, 256 GB SSD", "category": "desktop", "price_centavos": 950000, "stock": 6},
    {"sku": "DT-I5-16G-512", "name": "Refurbished desktop, Core i5, 16 GB RAM, 512 GB SSD", "category": "desktop", "price_centavos": 1280000, "stock": 3},
    {"sku": "DT-I3-4G-128", "name": "Refurbished desktop, Core i3, 4 GB RAM, 128 GB SSD", "category": "desktop", "price_centavos": 520000, "stock": 9},
    {"sku": "MON-22-FHD", "name": "22-inch Full HD monitor", "category": "monitor", "price_centavos": 380000, "stock": 12},
    {"sku": "CCTV-4CH-KIT", "name": "4-channel CCTV kit with 2 cameras", "category": "cctv", "price_centavos": 1450000, "stock": 4},
]


class ShopError(Exception):
    """A user-facing, safe-to-return error."""


class Shop:
    def __init__(self, db_path: str = ":memory:") -> None:
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS stock (sku TEXT PRIMARY KEY, qty INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS quotes (id TEXT PRIMARY KEY, items TEXT NOT NULL, total INTEGER NOT NULL, expires_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, quote_id TEXT NOT NULL, status TEXT NOT NULL, created_at REAL NOT NULL, confirmed_at REAL);
            """
        )
        if not self.db.execute("SELECT 1 FROM stock LIMIT 1").fetchone():
            self.db.executemany("INSERT INTO stock VALUES (?, ?)", [(p["sku"], p["stock"]) for p in CATALOG])
            self.db.commit()
        self._by_sku = {p["sku"]: p for p in CATALOG}

    # ---- read actions -------------------------------------------------
    def _qty(self, sku: str) -> int:
        row = self.db.execute("SELECT qty FROM stock WHERE sku = ?", (sku,)).fetchone()
        return int(row["qty"]) if row else 0

    def search_products(self, query: str = "", max_price_centavos: int | None = None, limit: int = 10) -> list[dict[str, Any]]:
        terms = [t for t in query.lower().split() if t]
        out = []
        for p in CATALOG:
            haystack = f"{p['name']} {p['category']} {p['sku']}".lower()
            if all(t in haystack for t in terms) and (max_price_centavos is None or p["price_centavos"] <= max_price_centavos):
                out.append({"sku": p["sku"], "name": p["name"], "price_centavos": p["price_centavos"], "in_stock": self._qty(p["sku"]) > 0})
        return out[: max(1, min(limit, 25))]

    def check_stock(self, sku: str) -> dict[str, Any]:
        if sku not in self._by_sku:
            raise ShopError(f"unknown sku: {sku}")
        return {"sku": sku, "available": self._qty(sku)}

    # ---- quote --------------------------------------------------------
    def create_quote(self, items: list[dict[str, Any]], ttl_seconds: int = 900, now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        if not items or len(items) > 20:
            raise ShopError("provide between 1 and 20 line items")
        lines, total = [], 0
        for item in items:
            sku, qty = item.get("sku"), item.get("qty")
            if sku not in self._by_sku:
                raise ShopError(f"unknown sku: {sku}")
            if not isinstance(qty, int) or isinstance(qty, bool) or qty < 1 or qty > 100:
                raise ShopError("qty must be an integer between 1 and 100")
            if qty > self._qty(sku):
                raise ShopError(f"insufficient stock for {sku}")
            price = self._by_sku[sku]["price_centavos"]
            lines.append({"sku": sku, "qty": qty, "unit_price_centavos": price})
            total += price * qty
        quote_id = "q_" + secrets.token_hex(6)
        self.db.execute("INSERT INTO quotes VALUES (?, ?, ?, ?)", (quote_id, json.dumps(lines), total, now + ttl_seconds))
        self.db.commit()
        return {"quote_id": quote_id, "lines": lines, "total_centavos": total, "expires_in_seconds": ttl_seconds}

    # ---- write: request only -----------------------------------------
    def place_order(self, quote_id: str, now: float | None = None) -> dict[str, Any]:
        """Create a PENDING order. Never completes a purchase by itself."""
        now = time.time() if now is None else now
        quote = self.db.execute("SELECT * FROM quotes WHERE id = ?", (quote_id,)).fetchone()
        if not quote:
            raise ShopError("unknown quote")
        if now > quote["expires_at"]:
            raise ShopError("quote expired; request a new one")
        if quote["total"] > MAX_ORDER_CENTAVOS:
            raise ShopError("order exceeds the per-order limit declared in action_trust.policies")
        order_id = "ord_" + secrets.token_hex(6)
        self.db.execute("INSERT INTO orders VALUES (?, ?, 'pending_human_confirmation', ?, NULL)", (order_id, quote_id, now))
        self.db.commit()
        return {
            "order_id": order_id,
            "status": "pending_human_confirmation",
            "message": "Order requested. It is NOT placed until the customer confirms it directly with the shop.",
        }

    # ---- human-only: deliberately not exposed as an agent tool --------
    def confirm_order(self, order_id: str, now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        order = self.db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
        if not order:
            raise ShopError("unknown order")
        if order["status"] != "pending_human_confirmation":
            raise ShopError(f"order is already {order['status']}")
        quote = self.db.execute("SELECT * FROM quotes WHERE id = ?", (order["quote_id"],)).fetchone()
        lines = json.loads(quote["items"])
        for line in lines:  # re-check stock at confirmation time
            if line["qty"] > self._qty(line["sku"]):
                raise ShopError(f"insufficient stock for {line['sku']}")
        for line in lines:
            self.db.execute("UPDATE stock SET qty = qty - ? WHERE sku = ?", (line["qty"], line["sku"]))
        self.db.execute("UPDATE orders SET status = 'confirmed', confirmed_at = ? WHERE id = ?", (now, order_id))
        self.db.commit()
        return {"order_id": order_id, "status": "confirmed", "total_centavos": quote["total"]}

    def get_order(self, order_id: str) -> dict[str, Any]:
        row = self.db.execute("SELECT id, status FROM orders WHERE id = ?", (order_id,)).fetchone()
        if not row:
            raise ShopError("unknown order")
        return {"order_id": row["id"], "status": row["status"]}
