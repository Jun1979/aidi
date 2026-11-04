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
