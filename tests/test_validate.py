from aidi.validate import validate


def test_shipped_signed_example_is_valid(signed_example):
    errors, _ = validate(signed_example)
    assert errors == []


def test_unsigned_draft_needs_flag(unsigned):
    assert validate(unsigned)[0]
    assert validate(unsigned, require_signature=False)[0] == []


def test_write_action_must_require_confirmation(unsigned):
    unsigned["agentic_object"]["actions"][3]["requires_confirmation"] = False
    errors, _ = validate(unsigned, require_signature=False)
    assert any("requires_confirmation" in e for e in errors)


def test_irreversible_action_must_require_confirmation(unsigned):
    action = unsigned["agentic_object"]["actions"][3]
    action["side_effects"] = "irreversible"
    action["requires_confirmation"] = False
    assert validate(unsigned, require_signature=False)[0]


def test_read_action_cannot_claim_side_effects(unsigned):
    unsigned["agentic_object"]["actions"][0]["side_effects"] = "reversible"
    assert validate(unsigned, require_signature=False)[0]


def test_duplicate_action_ids_rejected(unsigned):
    unsigned["agentic_object"]["actions"][1]["id"] = unsigned["agentic_object"]["actions"][0]["id"]
    errors, _ = validate(unsigned, require_signature=False)
    assert any("duplicate id" in e for e in errors)


def test_unknown_top_level_key_rejected_but_x_extensions_allowed(unsigned):
    unsigned["surprise"] = 1
    assert validate(unsigned, require_signature=False)[0]
    del unsigned["surprise"]
    unsigned["x-internal"] = {"anything": True}
    assert validate(unsigned, require_signature=False)[0] == []


def test_plain_http_endpoint_warns(unsigned):
    unsigned["agentic_object"]["actions"][0]["endpoint"]["url"] = "http://sample-pc-shop.example/mcp"
    errors, warnings = validate(unsigned, require_signature=False)
    assert errors == [] and any("not https" in w for w in warnings)
