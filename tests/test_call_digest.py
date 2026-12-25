"""The digest of one exact tool call (``call_sha256``): RFC 8785 over name and arguments."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from lumoauth_fastmcp import call_digest, canonical_json
from lumoauth_fastmcp.call_digest import CallDigestError, jcs

VECTOR_FILE = Path(__file__).parent / "vectors" / "call-digest.json"
VECTORS = json.loads(VECTOR_FILE.read_text(encoding="utf-8"))
CASES = VECTORS["cases"]


def arguments_of(case):
    return json.loads(case["arguments_json"]) if case["arguments_json"] is not None else None


def test_the_vector_file_is_complete():
    assert len(CASES) == 27
    assert len({case["description"] for case in CASES}) == 27


@pytest.mark.skipif(not os.environ.get("LUMO_SDK_CONTRACT"), reason="set LUMO_SDK_CONTRACT to compare")
def test_the_vector_file_is_the_copy_of_the_shared_one():
    shared = Path(os.environ["LUMO_SDK_CONTRACT"]) / "vectors" / "call-digest.json"
    assert VECTOR_FILE.read_bytes() == shared.read_bytes()


@pytest.mark.parametrize("case", CASES, ids=[case["description"] for case in CASES])
def test_vector(case):
    arguments = arguments_of(case)
    canonical = jcs({"arguments": {} if arguments is None else arguments, "name": case["name"]})
    assert canonical == case["canonical"]
    assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == case["call_sha256"]
    assert call_digest(case["name"], arguments) == case["call_sha256"]


def test_a_call_without_arguments_is_a_call_with_an_empty_object():
    assert call_digest("ping") == call_digest("ping", None) == call_digest("ping", {})
    assert jcs({"arguments": {}, "name": "ping"}) == '{"arguments":{},"name":"ping"}'


def test_the_order_of_the_arguments_does_not_matter_and_a_changed_value_does():
    one = call_digest("refund", {"invoice_id": "inv_7", "amount": 50})
    assert one == call_digest("refund", {"amount": 50, "invoice_id": "inv_7"})
    assert one != call_digest("refund", {"amount": 51, "invoice_id": "inv_7"})
    assert one != call_digest("Refund", {"amount": 50, "invoice_id": "inv_7"})
    assert one != call_digest("refund", {"amount": "50", "invoice_id": "inv_7"})


def test_member_names_sort_by_utf16_code_unit_which_the_tool_hash_does_not():
    """RFC 8785 sorts by UTF-16 code unit; the tool hash sorts by code point. They differ past U+FFFF."""
    astral, high = "\U0001f600", "\uff5e"  # D83D DE00 in UTF-16, and FF5E
    value = {astral: 1, high: 2}
    assert jcs(value) == '{"%s":1,"%s":2}' % (astral, high)  # D83D sorts before FF5E
    assert canonical_json(value) == '{"%s":2,"%s":1}' % (high, astral)  # U+FF5E before U+1F600


def test_numbers_and_strings_are_written_as_rfc_8785_writes_them():
    assert jcs([1.0, -0.0, 1e21, 1e-7, 0.1, 5e-324, 4.5, 2e-3, 1e30, 9007199254740991, 333333333.3333333]) == (
        "[1,0,1e+21,1e-7,0.1,5e-324,4.5,0.002,1e+30,9007199254740991,333333333.3333333]"
    )
    assert jcs("\u20ac$\u000f\nA'B\"\\\\\"/") == '"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"'
    assert jcs("\u007f\u00e9\u2028") == '"\u007f\u00e9\u2028"'
    assert jcs([True, False, None, "", [], {}]) == '[true,false,null,"",[],{}]'


@pytest.mark.parametrize(
    "arguments",
    [
        {"amount": float("nan")},
        {"amount": float("inf")},
        {"text": "\ud800"},
        {"\udfff": 1},
        {"when": object()},
        {1: "a number as a member name"},
        ["a", "list"],
        "text",
    ],
)
def test_a_call_that_has_no_digest_is_an_error(arguments):
    with pytest.raises(CallDigestError):
        call_digest("refund", arguments)


def test_a_name_that_is_not_a_string_and_deep_nesting_are_errors():
    with pytest.raises(CallDigestError):
        call_digest(7, {})  # type: ignore[arg-type]
    deep: dict = {}
    node = deep
    for _ in range(70):
        node["x"] = {}
        node = node["x"]
    with pytest.raises(CallDigestError):
        call_digest("refund", deep)
