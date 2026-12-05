import pytest

from aidi.canonical import canonicalize
from aidi.signing import generate_keypair, load_private_key, sign_manifest, verify_manifest, fingerprint


def test_canonical_is_order_independent_and_compact():
    assert canonicalize({"b": 1, "a": [1, {"d": 2, "c": 3}]}) == b'{"a":[1,{"c":3,"d":2}],"b":1}'


def test_floats_are_rejected():
    with pytest.raises(ValueError):
        canonicalize({"price": 9.99})


def _key():
    pem, pub = generate_keypair()
    return load_private_key(pem), pub


def test_sign_verify_roundtrip(unsigned):
    key, pub = _key()
    signed = sign_manifest(unsigned, key)
    result = verify_manifest(signed)
    assert result.ok and not result.bound_to_domain
    assert result.warnings  # honest about the missing domain binding


def test_domain_binding_with_expected_fingerprint(unsigned):
    key, pub = _key()
    signed = sign_manifest(unsigned, key)
    assert verify_manifest(signed, expected_fingerprint=fingerprint(pub)).bound_to_domain
    wrong = verify_manifest(signed, expected_fingerprint="sha256:" + "0" * 64)
    assert not wrong.ok


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m["identity"].update(name="Evil Shop"),
        lambda m: m["prompt_object"]["records"][0].update(answer="Lifetime warranty!"),
        lambda m: m["agentic_object"]["actions"][3].update(requires_confirmation=False),
        lambda m: m["action_trust"]["policies"].update(max_order_value_centavos=99999999),
    ],
)
def test_any_tampering_breaks_signature(unsigned, mutate):
    key, _ = _key()
    signed = sign_manifest(unsigned, key)
    mutate(signed)
    assert not verify_manifest(signed).ok


def test_swapping_in_attacker_key_is_caught_by_binding(unsigned):
    """An attacker can re-sign with their own key; only the fingerprint check catches it."""
    victim_key, victim_pub = _key()
    attacker_key, _ = _key()
    forged = sign_manifest(unsigned, attacker_key)
    assert verify_manifest(forged).ok  # internally consistent...
    assert not verify_manifest(forged, expected_fingerprint=fingerprint(victim_pub)).ok  # ...but not the real owner


def test_missing_signature():
    assert not verify_manifest({"action_trust": {}}).ok


def test_old_signed_manifest_is_flagged_not_silently_trusted(unsigned):
    import datetime as dt
    key, _ = _key()
    signed = sign_manifest(unsigned, key, now="2026-01-01T00:00:00Z")
    day = lambda n: dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(days=n)
    fresh = verify_manifest(signed, now=day(3))
    assert fresh.ok and not any("days ago" in w for w in fresh.warnings)
    old = verify_manifest(signed, now=day(200))
    assert old.ok and any("200 days ago" in w for w in old.warnings)             # still verifies, but the reader is told
    strict = verify_manifest(signed, max_age_days=30, now=day(200))
    assert not strict.ok and any("200 days old" in p for p in strict.problems)
    assert verify_manifest(signed, max_age_days=30, now=day(10)).ok


def test_manifest_dated_in_the_future_is_refused(unsigned):
    import datetime as dt
    key, _ = _key()
    signed = sign_manifest(unsigned, key, now="2030-01-01T00:00:00Z")
    r = verify_manifest(signed, now=dt.datetime(2026, 12, 5, tzinfo=dt.timezone.utc))
    assert not r.ok and any("future" in p for p in r.problems)


def test_unreadable_date_is_a_warning_by_default_and_an_error_when_strict(unsigned):
    key, _ = _key()
    signed = sign_manifest(unsigned, key, now="not-a-date")
    assert verify_manifest(signed).ok and any("last_updated" in w for w in verify_manifest(signed).warnings)
    assert not verify_manifest(signed, max_age_days=30).ok
