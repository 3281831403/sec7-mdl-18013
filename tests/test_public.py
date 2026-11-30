"""Public smoke tests for mDL device response validation."""

from __future__ import annotations

import hashlib

import pytest

from mdldoc import (
    decode_cbor,
    element_digest,
    encode_cbor,
    parse_device_request,
    session_transcript_digest,
    verify_device_response,
)

NS = "org.iso.18013.5.1"
DOCTYPE = "org.iso.18013.5.1.mDL"
NOW = 1_700_000_000
TX = session_transcript_digest([b"engagement", b"reader", b"handover"])
PAIRS = [(NS, "given_name", "Ada", 1), (NS, "age_over_18", True, 2)]
POLICY = {"now": NOW, "transcript_digest": TX}


def digest_for(element_id, value):
    return hashlib.sha256(encode_cbor([element_id, value])).digest()


def build_document(pairs, *, doc_type=DOCTYPE, start=NOW - 60, end=NOW + 60, signed=None):
    spaces = {}
    store = {}
    for namespace, element_id, value, digest_id in pairs:
        spaces.setdefault(namespace, []).append(
            {
                "digestID": digest_id,
                "elementIdentifier": element_id,
                "elementValue": value,
                "random": b"r" * 16,
            }
        )
        store.setdefault(namespace, {})[digest_id] = digest_for(element_id, value)
    mso = {
        "version": "1.0",
        "digestAlgorithm": "SHA-256",
        "docType": doc_type,
        "valueDigests": store,
        "validityInfo": {
            "signed": start if signed is None else signed,
            "validFrom": start,
            "validUntil": end,
        },
        "deviceKeyInfo": {"deviceKey": {"kty": "EC"}},
    }
    issuer_auth = encode_cbor([b"", {"docType": doc_type}, encode_cbor(mso), b"issuer-signature"])
    return {"docType": doc_type, "issuerAuth": issuer_auth, "nameSpaces": spaces}


def build_response(documents, *, status=0, version="1.0", tx=None):
    signature = encode_cbor(
        [b"", {"transcriptHash": TX if tx is None else tx}, b"", b"device-signature"]
    )
    return {
        "version": version,
        "status": status,
        "documents": documents,
        "deviceSignature": signature,
    }


def request_for(*identifiers, doc_type=DOCTYPE, namespace=NS):
    return {"docType": doc_type, "nameSpaces": {namespace: list(identifiers)}}


def test_cbor_subset_is_definite_and_unambiguous():
    value = {"b": 1, "a": [b"x", -1, True]}
    assert decode_cbor(encode_cbor(value)) == {"a": [b"x", -1, True], "b": 1}
    assert encode_cbor({"b": 1, "a": 2}) == encode_cbor({"a": 2, "b": 1})

    for payload in (b"\x9f\xff", b"\x7f\xff", b"\xd2\x00", b"\xa2\x00\x01\x00\x02", b"\x82\x01"):
        with pytest.raises(ValueError):
            decode_cbor(payload)


def test_element_digest_uses_the_canonical_array_form():
    expected = hashlib.sha256(encode_cbor(["given_name", "Ada"])).digest()

    assert element_digest("given_name", "Ada") == expected
    assert element_digest("given_name", "Ada") != element_digest("given_name", "Grace")
    assert element_digest("age_over_18", True) == hashlib.sha256(
        encode_cbor(["age_over_18", True])
    ).digest()


def test_device_request_requires_a_known_version():
    items = encode_cbor({"docType": DOCTYPE, "nameSpaces": {NS: ["given_name"]}})
    parsed = parse_device_request(
        encode_cbor({"version": "1.0", "docRequests": [{"itemsRequest": items}]})
    )

    assert parsed == {"docType": DOCTYPE, "nameSpaces": {NS: ["given_name"]}}

    with pytest.raises(ValueError):
        parse_device_request(
            encode_cbor({"version": "2.0", "docRequests": [{"itemsRequest": items}]})
        )
    with pytest.raises(ValueError):
        parse_device_request(encode_cbor({"version": "1.0", "docRequests": []}))


def test_valid_device_response_releases_requested_elements():
    response = build_response([build_document(PAIRS)])

    result = verify_device_response(response, request_for("given_name", "age_over_18"), POLICY)

    assert result["ok"] is True
    assert result["reason"] is None
    assert result["stage"] == "emit"
    assert result["documents"][0]["elements"][NS] == {"given_name": "Ada", "age_over_18": True}

    detached = {"now": NOW, "transcript_digest": session_transcript_digest([b"other"])}
    assert verify_device_response(response, request_for("given_name", "age_over_18"), detached)["ok"] is False


def test_doc_type_and_validity_boundaries_are_enforced():
    request = request_for("given_name")

    wrong_type = build_response([build_document(PAIRS, doc_type=DOCTYPE.lower())])
    refused = verify_device_response(wrong_type, request, POLICY)
    assert refused["ok"] is False
    assert refused["reason"] == "doctype"

    expired = build_response([build_document([PAIRS[0]], end=NOW)])
    stale = verify_device_response(expired, request, POLICY)
    assert stale["ok"] is False
    assert stale["stage"] == "validity"
    assert stale["documents"] is None