"""ISO 18013-5 mDL device response validation.

The module implements the reader side of a mobile driving licence exchange: a
definite-length CBOR subset, request parsing, issuer auth opening, MSO policy
checks, element digest matching and device signature binding.  Stages run in a
fixed order and the first failing stage decides the verdict.
"""

from __future__ import annotations

import hashlib

_MAX_DEPTH = 8
_LENGTH_SIZES = {24: 1, 25: 2, 26: 4, 27: 8}
_DIGESTS = {"SHA-256": hashlib.sha256}
_STAGES = ("cbor", "response", "request", "issuer-auth", "mso", "digest", "device-signature", "emit")


class _Reject(ValueError):
    """ValueError carrying the pipeline stage and a stable reason name."""

    def __init__(self, stage, reason, message=""):
        super().__init__(message or reason)
        self.stage = stage
        self.reason = reason


def _bad(stage, message=""):
    return _Reject(stage, stage, message)


def _need(data, offset, count):
    if count < 0 or offset < 0 or offset + count > len(data):
        raise _bad("cbor", "truncated")
    return data[offset : offset + count]


def _length(data, offset, info):
    if info < 24:
        return info, offset
    if info == 31:
        raise _bad("cbor", "indefinite length items are not allowed")
    if info not in _LENGTH_SIZES:
        raise _bad("cbor", "reserved additional information")
    size = _LENGTH_SIZES[info]
    return int.from_bytes(_need(data, offset, size), "big"), offset + size


def _decode_at(data, offset, depth):
    if depth > _MAX_DEPTH:
        raise _bad("cbor", "nesting is too deep")
    head = _need(data, offset, 1)[0]
    major = head >> 5
    info = head & 0x1F
    offset += 1
    if major == 7:
        if info == 20:
            return False, offset
        if info == 21:
            return True, offset
        if info == 22:
            return None, offset
        raise _bad("cbor", "unsupported simple value")
    if major == 6:
        raise _bad("cbor", "tagged items are not allowed")
    length, offset = _length(data, offset, info)
    if major == 0:
        return length, offset
    if major == 1:
        return -1 - length, offset
    if major == 2:
        chunk = _need(data, offset, length)
        return bytes(chunk), offset + length
    if major == 3:
        chunk = _need(data, offset, length)
        try:
            return chunk.decode("utf-8"), offset + length
        except UnicodeDecodeError as exc:
            raise _bad("cbor", "text is not utf-8") from exc
    if major == 4:
        items = []
        for _ in range(length):
            item, offset = _decode_at(data, offset, depth + 1)
            items.append(item)
        return items, offset
    if major == 5:
        mapping = {}
        seen = set()
        for _ in range(length):
            key, offset = _decode_at(data, offset, depth + 1)
            value, offset = _decode_at(data, offset, depth + 1)
            encoded_key = encode_cbor(key)
            if encoded_key in seen:
                raise _bad("cbor", "duplicate map key")
            seen.add(encoded_key)
            try:
                mapping[key] = value
            except TypeError as exc:
                raise _bad("cbor", "unsupported map key") from exc
        return mapping, offset
    raise _bad("cbor", "unsupported major type")


def decode_cbor(data):
    """Decode one definite-length CBOR item and reject trailing bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("cbor payload must be bytes")
    raw = bytes(data)
    value, offset = _decode_at(raw, 0, 0)
    if offset != len(raw):
        raise _bad("cbor", "trailing bytes")
    return value


def _head(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 256:
        return bytes([(major << 5) | 24, value])
    if value < 65536:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")
    if value < 2**32:
        return bytes([(major << 5) | 26]) + value.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + value.to_bytes(8, "big")


def encode_cbor(value):
    """Encode a value deterministically; map keys are sorted by their encoding."""
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        return _head(2, len(value)) + bytes(value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _head(4, len(value)) + b"".join(encode_cbor(item) for item in value)
    if isinstance(value, dict):
        pairs = sorted(value.items(), key=lambda pair: encode_cbor(pair[0]))
        return _head(5, len(value)) + b"".join(
            encode_cbor(key) + encode_cbor(item) for key, item in pairs
        )
    raise ValueError("unsupported cbor value")


def element_digest(element_id, value, algorithm="SHA-256"):
    """Digest one issuer signed element the way the mso records it."""
    if not isinstance(element_id, str) or not element_id:
        raise ValueError("element identifier must be text")
    if algorithm not in _DIGESTS:
        raise _bad("mso", "unsupported digest algorithm")
    return _DIGESTS[algorithm](encode_cbor([element_id, value])).digest()


def parse_cose_sign1(raw):
    """Open one COSE_Sign1 structure into its four parts."""
    cose = decode_cbor(raw) if isinstance(raw, (bytes, bytearray)) else raw
    if not isinstance(cose, list) or len(cose) != 4:
        raise _bad("issuer-auth", "cose sign1 must be a four item array")
    protected, unprotected, payload, signature = cose
    if not isinstance(protected, (bytes, bytearray)):
        raise _bad("issuer-auth", "protected header must be bytes")
    if not isinstance(unprotected, dict):
        raise _bad("issuer-auth", "unprotected header must be a map")
    if not isinstance(payload, (bytes, bytearray)):
        raise _bad("issuer-auth", "payload must be bytes")
    if not isinstance(signature, (bytes, bytearray)) or not signature:
        raise _bad("issuer-auth", "signature must be non empty bytes")
    return {
        "protected": bytes(protected),
        "unprotected": dict(unprotected),
        "payload": bytes(payload),
        "signature": bytes(signature),
    }


def parse_device_request(raw):
    """Parse a device request into docType plus requested element identifiers."""
    request = decode_cbor(raw) if isinstance(raw, (bytes, bytearray)) else raw
    if not isinstance(request, dict):
        raise _bad("request", "device request must be a map")
    if request.get("version") != "1.0":
        raise _bad("request", "unsupported device request version")
    entries = request.get("docRequests")
    if not isinstance(entries, list) or not entries:
        raise _bad("request", "doc requests must be a non empty array")
    normalised_entries = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise _bad("request", "doc request must be a map")
        items = entry.get("itemsRequest")
        if not isinstance(items, (bytes, bytearray)):
            raise _bad("request", "items request must be bytes")
        parsed = decode_cbor(items)
        if not isinstance(parsed, dict):
            raise _bad("request", "items request must be a map")
        doc_type = parsed.get("docType")
        if not isinstance(doc_type, str) or not doc_type:
            raise _bad("request", "items request must carry a doc type")
        spaces = parsed.get("nameSpaces")
        if not isinstance(spaces, dict) or not spaces:
            raise _bad("request", "items request must carry namespaces")
        normalised = {}
        for namespace, identifiers in spaces.items():
            if not isinstance(namespace, str) or not namespace:
                raise _bad("request", "namespace must be text")
            if not isinstance(identifiers, list) or not identifiers:
                raise _bad("request", "namespace must request elements")
            for identifier in identifiers:
                if not isinstance(identifier, str) or not identifier:
                    raise _bad("request", "element identifier must be text")
            normalised[namespace] = list(identifiers)
        normalised_entries.append({"docType": doc_type, "nameSpaces": normalised})
    return normalised_entries[0]


def validate_mso(mso, doc_type, now, max_skew=0):
    """Check the mobile security object against the request and the clock."""
    if not isinstance(mso, dict):
        raise _bad("mso", "mobile security object must be a map")
    if mso.get("version") != "1.0":
        raise _bad("mso", "unsupported mso version")
    if mso.get("digestAlgorithm") not in _DIGESTS:
        raise _bad("mso", "unsupported digest algorithm")
    mso_doc_type = mso.get("docType")
    if not isinstance(mso_doc_type, str) or not mso_doc_type:
        raise _bad("doctype", "mso must carry a doc type")
    if mso_doc_type != doc_type:
        raise _bad("doctype", "doc type mismatch")
    digests = mso.get("valueDigests")
    if not isinstance(digests, dict) or not digests:
        raise _bad("mso", "value digests must be a non empty map")
    key_info = mso.get("deviceKeyInfo")
    if not isinstance(key_info, dict) or not isinstance(key_info.get("deviceKey"), (dict, bytes)):
        raise _bad("mso", "device key is missing")
    validity = mso.get("validityInfo")
    if not isinstance(validity, dict):
        raise _bad("mso", "validity info is missing")
    signed = validity.get("signed")
    start = validity.get("validFrom")
    end = validity.get("validUntil")
    for label, value in (("signed", signed), ("validFrom", start), ("validUntil", end)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise _bad("mso", f"{label} must be an epoch second")
    if signed > start:
        raise _bad("mso", "mso was signed after it became valid")
    if int(now) + max_skew < start:
        raise _bad("validity", "not yet valid")
    if int(now) + max_skew >= end:
        raise _bad("validity", "expired")
    return mso


def session_transcript_digest(transcript):
    """Digest of the session transcript that the device signature covers."""
    return hashlib.sha256(encode_cbor(transcript)).digest()


def _fail(stage, reason):
    return {"ok": False, "reason": reason, "stage": stage, "documents": None}


def _check_device_signature(signature, policy):
    try:
        cose = parse_cose_sign1(signature)
    except _Reject as exc:
        raise _bad("device-signature", exc.reason) from exc
    expected = policy.get("transcript_digest")
    if not isinstance(expected, (bytes, bytearray)):
        raise ValueError("policy must carry a transcript_digest")
    recorded = cose["unprotected"].get("transcriptHash")
    if not isinstance(recorded, (bytes, bytearray)):
        raise _bad("device-signature", "signature must carry a transcript hash")
    if bytes(recorded) != bytes(expected):
        raise _bad("device-signature", "transcript hash mismatch")
    return cose


def _check_document(entry, doc_type, wanted, now, policy):
    if not isinstance(entry, dict):
        raise _bad("response", "document must be a map")
    if not isinstance(entry.get("docType"), str) or not entry["docType"]:
        raise _bad("doctype", "document must carry a doc type")
    try:
        cose = parse_cose_sign1(entry.get("issuerAuth"))
    except _Reject as exc:
        raise _bad("issuer-auth", exc.reason) from exc
    if not cose["payload"]:
        raise _bad("issuer-auth", "issuer auth must carry the mso")
    mso = decode_cbor(cose["payload"])
    if not isinstance(mso, dict):
        raise _bad("mso", "mso must be a map")
    mso_doc_type = mso.get("docType")
    if cose["unprotected"].get("docType") != mso_doc_type:
        raise _bad("doctype", "issuer header and mso disagree")
    if entry["docType"] != mso_doc_type:
        raise _bad("doctype", "document and mso disagree")
    validate_mso(mso, doc_type, now, int(policy.get("max_skew", 0)))
    namespaces = entry.get("nameSpaces")
    if not isinstance(namespaces, dict):
        raise _bad("response", "document must carry namespaces")
    wanted = wanted or {}
    disclosed = {}
    for namespace, identifiers in namespaces.items():
        if namespace not in wanted:
            raise _bad("element", "unrequested namespace was disclosed")
        if not isinstance(identifiers, list):
            raise _bad("response", "namespace items must be an array")
        by_id = {}
        for item in identifiers:
            if not isinstance(item, dict):
                raise _bad("response", "signed item must be a map")
            identifier = item.get("elementIdentifier")
            if not isinstance(identifier, str) or not identifier:
                raise _bad("element", "element identifier must be text")
            if identifier in by_id:
                raise _bad("response", "duplicate element identifier")
            by_id[identifier] = item
        requested = wanted[namespace]
        for identifier in by_id:
            if identifier not in requested:
                raise _bad("element", "unrequested element was disclosed")
        store = mso["valueDigests"].get(namespace)
        if not isinstance(store, dict):
            raise _bad("digest", "namespace is not covered by the mso")
        for identifier in requested:
            item = by_id.get(identifier)
            if item is None:
                raise _bad("element", "requested element is missing")
            digest_id = item.get("digestID")
            if isinstance(digest_id, bool) or not isinstance(digest_id, int):
                raise _bad("digest", "digest id must be an integer")
            recorded = store.get(digest_id)
            if not isinstance(recorded, (bytes, bytearray)):
                raise _bad("digest", "element digest is not recorded")
            actual = element_digest(
                identifier, item.get("elementValue"), mso.get("digestAlgorithm")
            )
            if actual != bytes(recorded):
                raise _bad("digest", "element digest mismatch")
        disclosed[namespace] = {
            identifier: by_id[identifier].get("elementValue") for identifier in requested
        }
    for namespace in wanted:
        if namespace not in namespaces:
            raise _bad("element", "requested namespace is missing")
    return {"docType": mso["docType"], "elements": disclosed}


def verify_device_response(response, request, policy):
    """Run the ordered device response pipeline and report the first failure."""
    if not isinstance(request, dict) or not isinstance(policy, dict):
        raise ValueError("request and policy must be mappings")
    try:
        document = decode_cbor(response) if isinstance(response, (bytes, bytearray)) else response
    except _Reject as exc:
        return _fail("cbor", exc.reason)
    if not isinstance(document, dict):
        return _fail("cbor", "malformed")
    if document.get("version") != "1.0":
        return _fail("response", "version")
    if document.get("status") != 0:
        return _fail("response", "status")
    documents = document.get("documents")
    if not isinstance(documents, list) or not documents:
        return _fail("response", "malformed")
    now = policy.get("now")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy must carry an integer now")
    try:
        released = [
            _check_document(entry, request.get("docType"), request.get("nameSpaces"), now, policy)
            for entry in documents
        ]
        _check_device_signature(document.get("deviceSignature"), policy)
    except _Reject as exc:
        return _fail(exc.stage, exc.reason)
    return {"ok": True, "reason": None, "stage": "emit", "documents": released}