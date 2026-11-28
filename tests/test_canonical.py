"""RFC 8785 vectors. sort_keys is a different function and must not be used."""

import json

from caar_mcp import canonicalize

# RFC 8785 section 3.3, checked against the RFC text and rfc8785 0.1.4.
RFC_INPUT = {
    "numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 1e-27],
    "string": "\u20ac$\u000f\nA'\u0042\u0022\u005c\\\"/",
    "literals": [None, True, False],
}
RFC_CANONICAL = (
    b'{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
    b'"string":"\xe2\x82\xac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
)


def test_rfc8785_section_3_3_vector() -> None:
    assert canonicalize(RFC_INPUT) == RFC_CANONICAL


def test_utf16_key_order_differs_from_sort_keys() -> None:
    emoji = "\U0001f600"
    private_use = "\ue000"
    payload = {private_use: "bmp", emoji: "supplementary"}
    canonical = canonicalize(payload)
    sorted_keys = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert canonical != sorted_keys
    # UTF-16 code units put the emoji (surrogate pair D83D...) before U+E000.
    assert canonical.index(emoji.encode()) < canonical.index(private_use.encode())
    assert sorted_keys.index(private_use.encode()) < sorted_keys.index(emoji.encode())


def test_sort_keys_can_collide_with_jcs_on_bmp_payloads() -> None:
    """Some payloads match sort_keys by accident. Key order above U+FFFF does not.

    That collision is why a passing ``json.dumps(..., sort_keys=True)`` check is
    not evidence of RFC 8785. The UTF-16 test is the one that separates them.
    """
    dumped = json.dumps(RFC_INPUT, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert dumped == RFC_CANONICAL
    emoji = "\U0001f600"
    private_use = "\ue000"
    payload = {private_use: 1, emoji: 2}
    assert canonicalize(payload) != json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
