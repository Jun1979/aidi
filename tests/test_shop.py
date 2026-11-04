import pytest

from aidi.shop import MAX_ORDER_CENTAVOS, Shop, ShopError


@pytest.fixture
def shop():
    return Shop(":memory:")


def test_manifest_policy_matches_backend_limit(signed_example):
    assert signed_example["action_trust"]["policies"]["max_order_value_centavos"] == MAX_ORDER_CENTAVOS


def test_search_respects_price_filter(shop):
    cheap = shop.search_products("desktop", max_price_centavos=1000000)
    assert cheap and all(p["price_centavos"] <= 1000000 for p in cheap)


def test_quote_total_and_validation(shop):
    q = shop.create_quote([{"sku": "MON-22-FHD", "qty": 2}])
    assert q["total_centavos"] == 2 * 380000
    with pytest.raises(ShopError):
        shop.create_quote([{"sku": "NOPE", "qty": 1}])
    with pytest.raises(ShopError):
        shop.create_quote([{"sku": "MON-22-FHD", "qty": 0}])
    with pytest.raises(ShopError):
        shop.create_quote([{"sku": "MON-22-FHD", "qty": True}])  # bool is not a quantity
    with pytest.raises(ShopError):
        shop.create_quote([{"sku": "MON-22-FHD", "qty": 999}])


def test_agent_can_only_request_an_order(shop):
    q = shop.create_quote([{"sku": "DT-I5-8G-256", "qty": 1}])
    order = shop.place_order(q["quote_id"])
    assert order["status"] == "pending_human_confirmation"
    assert shop.check_stock("DT-I5-8G-256")["available"] == 6  # stock untouched until a human confirms


def test_human_confirmation_completes_and_cannot_repeat(shop):
    q = shop.create_quote([{"sku": "DT-I5-8G-256", "qty": 2}])
    order = shop.place_order(q["quote_id"])
    assert shop.confirm_order(order["order_id"])["status"] == "confirmed"
    assert shop.check_stock("DT-I5-8G-256")["available"] == 4
    with pytest.raises(ShopError):
        shop.confirm_order(order["order_id"])


def test_expired_quote_rejected(shop):
    q = shop.create_quote([{"sku": "MON-22-FHD", "qty": 1}], ttl_seconds=10, now=1000.0)
    with pytest.raises(ShopError):
        shop.place_order(q["quote_id"], now=1011.0)


def test_order_over_policy_limit_rejected():
    shop = Shop(":memory:")
    q = shop.create_quote([{"sku": "MON-22-FHD", "qty": 12}, {"sku": "CCTV-4CH-KIT", "qty": 4}])
    assert q["total_centavos"] > MAX_ORDER_CENTAVOS
    with pytest.raises(ShopError):
        shop.place_order(q["quote_id"])


def test_stock_rechecked_at_confirmation(shop):
    q1 = shop.create_quote([{"sku": "CCTV-4CH-KIT", "qty": 3}])
    q2 = shop.create_quote([{"sku": "CCTV-4CH-KIT", "qty": 3}])
    o1, o2 = shop.place_order(q1["quote_id"]), shop.place_order(q2["quote_id"])
    shop.confirm_order(o1["order_id"])
    with pytest.raises(ShopError):
        shop.confirm_order(o2["order_id"])  # second human confirmation finds no stock
