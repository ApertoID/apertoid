"""Hostile input: replay by nonce spelling, and values meant to raise.

Every case here goes through the public entry points. A verifier must return a
result for any input that a remote party controls, never raise.
"""

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)

from apertoid import sig  # noqa: E402
from apertoid.parser import parse_record  # noqa: E402
from apertoid.resolver import (  # noqa: E402
    DnsPythonResolver,
    LookupStatus,
    StaticResolver,
)
from apertoid.verify import Outcome, verify_apertoid, verify_request  # noqa: E402

NOW = 1800000000
URL = "https://agent.example.com/mcp"
SK = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"hostile").digest())
PK = sig.b64_unpadded(SK.public_key().public_bytes_raw())


def _header(d="example.com", s="bot", t=str(NOW), n="a1b2c3d4e5f6"):
    return sig.build_header(
        d, s, t, n, sig.sign(SK, d, s, t, n, "POST", "/pay", b"{}"))


def _resolver(d="example.com", s="bot", exp="4102444800"):
    return StaticResolver({
        f"_apertoid.{d}": "v=APERTOID1; p=reject",
        f"{s}._apertoid.{d}":
            f"v=APERTOID1; url={URL}; k=ed25519; pk={PK}; exp={exp}",
    })


def _verify(header, resolver=None, seen=None):
    return verify_request(
        header, resolver or _resolver(), "POST", "/pay", b"{}", URL,
        current_time=NOW, seen_nonces=set() if seen is None else seen)


# --- replay by changing the spelling of the nonce ---------------------------

@pytest.mark.parametrize("spelling", ["A1B2C3D4E5F6", "A1b2c3d4e5f6",
                                      "a1b2c3d4e5F6"])
def test_replay_with_other_nonce_case_is_rejected(spelling):
    seen = set()
    header = _header()
    assert _verify(header, seen=seen).outcome is Outcome.PASS
    assert _verify(header, seen=seen).outcome is Outcome.NONCE_REUSED
    again = header.replace("a1b2c3d4e5f6", spelling)
    assert again != header
    assert _verify(again, seen=seen).outcome is Outcome.MALFORMED
    direct = sig.verify(again, SK.public_key(), "POST", "/pay", b"{}",
                        current_time=NOW, seen_nonces=set())
    assert direct.result == "malformed"


# --- nonce format (-sig Section 2.3) ----------------------------------------

@pytest.mark.parametrize("n,ok", [
    ("a" * 7, False), ("a" * 8, True), ("0123456789abcdef", True),
    ("0123456789abcdef" * 2, True), ("a" * 33, False), ("g" * 8, False),
    ("a1b2c3d4\n", False),
])
def test_nonce_format(n, ok):
    expected = Outcome.PASS if ok else Outcome.MALFORMED
    assert _verify(_header(n=n)).outcome is expected


# --- names that the draft allows, or that DNS cannot carry ------------------

@pytest.mark.parametrize("d,s", [
    ("3example.com", "bot"), ("example.com", "42agents"),
    ("a" * 63 + ".example", "b" * 63), ("_scope.example.com", "bot"),
])
def test_valid_names_are_accepted(d, s):
    assert _verify(_header(d=d, s=s), _resolver(d=d, s=s)).outcome is Outcome.PASS


@pytest.mark.parametrize("d,s", [
    ("a" * 64 + ".example", "bot"), ("example.com", "b" * 64),
    (".".join(["a" * 60] * 5), "bot"), ("example..com", "bot"),
    ("-a.example", "bot"), ("a-.example", "bot"), ("example.com", "bot-"),
])
def test_invalid_names_are_malformed_before_dns(d, s):
    class NoDns:
        def txt(self, name):  # pragma: no cover - must not be reached
            raise AssertionError(f"looked up {name!r}")

    assert _verify(_header(d=d, s=s), NoDns()).outcome is Outcome.MALFORMED


@pytest.mark.parametrize("target", [
    "a" * 64 + "._apertoid.example", ".".join(["a" * 60] * 5), "a..example",
])
def test_include_target_that_dns_cannot_carry_is_malformed(target):
    assert not parse_record(f"v=APERTOID1; include={target}").is_valid


# --- numbers long enough to make int() raise --------------------------------

@pytest.mark.parametrize("t", ["1" * 21, "1" * 5000, "0" + str(NOW), "-1", ""])
def test_timestamp_out_of_format_is_malformed(t):
    assert _verify(_header(t=t)).outcome is Outcome.MALFORMED


def test_very_long_exp_does_not_raise():
    assert _verify(_header(), _resolver(exp="9" * 5000)).outcome is Outcome.PASS
    # Leading zeros do not turn a past date into a future one.
    past = "0" * 5000 + "1700000000"
    assert _verify(_header(), _resolver(exp=past)).outcome is Outcome.EXPIRED


# --- repeated tags ----------------------------------------------------------

def test_repeated_header_tag_is_malformed():
    assert _verify("d=other.example; " + _header()).outcome is Outcome.MALFORMED


# --- the live resolver never raises on an impossible name (no network) ------

@pytest.mark.parametrize("name", [
    "a" * 64 + ".example", ".".join(["a" * 60] * 6), "a..example",
])
def test_live_resolver_impossible_name_is_empty(name):
    pytest.importorskip("dns.resolver")
    assert DnsPythonResolver().txt(name).status is LookupStatus.EMPTY


def test_direct_dns_verification_with_impossible_selector():
    pytest.importorskip("dns.resolver")

    class Live(DnsPythonResolver):
        def txt(self, name):
            if name == "_apertoid.example.com":
                return _resolver().txt(name)
            return super().txt(name)

    res = verify_apertoid("example.com", "b" * 64, URL, Live(), current_time=NOW)
    assert res.outcome is Outcome.PERMERROR
