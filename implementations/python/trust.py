"""The sid/0.2 trust layer — issuer signatures, trust anchors, the
newest-version check and signed runtime statements.

`sid.verify_sid` decides whether a document is `ok` (well formed and
consistent). This module decides whether it is `trusted`:

`ok`      sid.py found no error, every key proof verified, and the issuer
          signature verified if its key is known.
`trusted` `ok`, AND the issuer signature verified against a trust anchor the
          READER supplied, with a key that was valid when it signed, AND status
          is `live`, AND (if the reader knows the newest version) this is that
          version. Act only on `trusted`.

A sid/0.1 document, or an unsigned sid/0.2 document, can be ok but never
trusted. Mirrors `implementations/typescript/src/trust.ts` rule for rule;
`conformance/v0.2/vectors.json` is the shared proof.

    import trust
    r = trust.verify(cert, trust=anchors, previous=prev, head=None, require_anchor=False)
"""
from __future__ import annotations

import copy
import hashlib
import json
import re

import sid
import sigs
from canonical import _canon_numbers, _prune

RUNTIME_FORMAT = "sid-runtime/0.2"
#: Endpoint types that must be reached through a key of a matching type.
ENDPOINT_KEY = {"nostr": "nostr", "meshenger-lan": "meshenger"}
ENDPOINT_TYPES = ("nostr", "meshenger-lan", "sip", "a2a", "mcp", "https")

HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
HEX128 = re.compile(r"^[0-9a-f]{128}\Z")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\Z")
ID_RE = sid.ID_RE
issue_message = sid.issue_message
find_secrets = sid.find_secrets


def _is_time(v) -> bool:
    return isinstance(v, str) and bool(sid.TIME_RE.match(v))


def canon(obj) -> str:
    """Canonical JSON of any object (no key excluded)."""
    return json.dumps(_prune(_canon_numbers(obj)), sort_keys=True, separators=(",", ":"))


def _body(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if k not in ("hash", "proof") and not k.startswith("_")}


def doc_hash(doc: dict) -> str:
    """Hash of a signed document (certificate, runtime statement, QR document):
    everything except `hash`, `proof` and "_" keys. Equal to sid.sid_hash for
    sid/0.2 certificates."""
    return hashlib.sha256(canon(_body(doc)).encode()).hexdigest()


def sign_document(doc: dict, alg: str, secret_hex: str) -> dict:
    """Stamp hashes and the issuer proof (tooling and fixtures only)."""
    if doc.get("format") == sid.FORMAT_0_1:
        raise ValueError("sid/0.1 has no issuer signature; upgrade to sid/0.2 first")
    out = copy.deepcopy(doc)
    out.pop("proof", None)
    if out.get("format") == sid.FORMAT_0_2:
        out = sid._finalize(out)
    else:
        out["hash"] = doc_hash(out)
    out["proof"] = {"alg": alg, "signature": sigs.sign(alg, secret_hex, issue_message(out["format"], out["hash"]))}
    return out


def issuer_check(doc: dict, trust, signed_at) -> tuple:
    """Returns (errors, untrusted reasons, issuer_verified)."""
    errors, untrusted = [], []
    issuer = doc.get("issuer")
    proof = doc.get("proof")
    if not isinstance(issuer, dict) or not isinstance(issuer.get("id"), str) or not issuer.get("id") \
            or not isinstance(issuer.get("kid"), str) or not issuer.get("kid"):
        errors.append("issuer must be {id, kid}")
        return errors, untrusted, False
    if not isinstance(proof, dict) or proof.get("alg") not in sigs.ALGS \
            or not isinstance(proof.get("signature"), str) or not HEX128.match(proof["signature"]):
        errors.append("proof must be {alg, signature} with a supported alg and a 128-hex signature")
        return errors, untrusted, False
    if not isinstance(trust, dict) or not isinstance(trust.get("issuers"), dict):
        untrusted.append("no trust anchors supplied")
        return errors, untrusted, False
    anchor = trust["issuers"].get(issuer["id"])
    if not isinstance(anchor, dict):
        untrusted.append(f"issuer {issuer['id']} is not a trust anchor")
        return errors, untrusted, False
    keys = anchor.get("keys") if isinstance(anchor.get("keys"), list) else []
    key = next((k for k in keys if isinstance(k, dict) and k.get("kid") == issuer["kid"]), None)
    if key is None:
        untrusted.append(f"issuer {issuer['id']} has no key {issuer['kid']}")
        return errors, untrusted, False
    if key.get("alg") != proof["alg"]:
        errors.append("proof.alg does not match the issuer key")
        return errors, untrusted, False
    if not sigs.verify(proof["alg"], str(key.get("public_key")),
                       issue_message(str(doc.get("format")), str(doc.get("hash"))), proof["signature"]):
        errors.append("issuer signature does not verify")
        return errors, untrusted, False
    # The signature is genuine; was the key allowed to make it?
    if key.get("compromised") is True:
        untrusted.append(f"issuer key {issuer['kid']} is marked compromised")
        return errors, untrusted, False
    if _is_time(signed_at):
        if _is_time(key.get("not_before")) and signed_at < key["not_before"]:
            untrusted.append(f"signed before issuer key {issuer['kid']} was valid")
            return errors, untrusted, False
        if _is_time(key.get("not_after")) and signed_at >= key["not_after"]:
            untrusted.append(f"signed after issuer key {issuer['kid']} expired")
            return errors, untrusted, False
        if _is_time(key.get("revoked_at")) and signed_at >= key["revoked_at"]:
            untrusted.append(f"signed after issuer key {issuer['kid']} was revoked")
            return errors, untrusted, False
    return errors, untrusted, True


def verify(cert, trust=None, previous=None, head=None, require_anchor=False) -> dict:
    """Verify a sid/0.1 or sid/0.2 certificate and decide whether it is trusted.

    trust     {"issuers": {id: {"keys": [{kid, alg, public_key, not_before?,
              not_after?, revoked_at?, compromised?}]}}} — supplied by the
              reader, never read from the certificate.
    previous  the previous version, to check the chain link.
    head      {"version", "hash"} of the newest version the reader knows.
    require_anchor  treat an unanchored document as untrusted.
    """
    errors, untrusted = [], []
    result = {"ok": False, "trusted": False, "errors": errors, "untrusted": untrusted,
              "anchored": False, "chain": None}
    if not isinstance(cert, dict):
        errors.append("not an object")
        return result
    has_previous = isinstance(previous, dict)
    errors.extend(sid.verify_sid(cert, previous if has_previous else None)["errors"])
    # A supplied previous version must itself be intact, or the link proves nothing.
    if has_previous and sid.sid_hash(previous) != previous.get("hash"):
        errors.append("the supplied previous version does not match its own hash")

    verified = False
    if cert.get("format") == sid.FORMAT_0_1:
        untrusted.append("sid/0.1 has no issuer signature")
    elif cert.get("format") == sid.FORMAT_0_2:
        if "issuer" not in cert and "proof" not in cert:
            untrusted.append("not signed by an issuer")
        else:
            e, u, verified = issuer_check(cert, trust, cert.get("updated"))
            for x in e:
                if x not in errors:
                    errors.append(x)
            untrusted.extend(u)
    if cert.get("status") != "live":
        untrusted.append(f"status is {_js_str(cert.get('status'))}, not live")
    if isinstance(head, dict) and (head.get("version") != cert.get("version") or head.get("hash") != cert.get("hash")):
        untrusted.append("a newer version of this certificate is known")
    t = cert.get("time")
    result["anchored"] = isinstance(t, dict) and t.get("anchored") is True
    if require_anchor and not result["anchored"]:
        untrusted.append("not anchored (time.anchored is not true)")
    result["chain"] = None if cert.get("version") == 1 else ("verified" if has_previous else "unchecked")

    result["ok"] = not errors
    if not result["ok"] and result["chain"] == "verified":
        result["chain"] = None
    result["trusted"] = result["ok"] and verified and not untrusted
    return result


def _js_str(v) -> str:
    """String(v) as TypeScript would print it, so messages match exactly."""
    if v is None:
        return "undefined"
    if v is True:
        return "true"
    if v is False:
        return "false"
    return str(v)


def verify_runtime(stmt, cert, trust=None, now=None, head=None) -> dict:
    """Verify a sid-runtime/0.2 statement against its certificate."""
    errors, untrusted = [], []
    add = errors.append
    result = {"ok": False, "trusted": False, "errors": errors, "untrusted": untrusted}
    if not isinstance(stmt, dict):
        add("not an object")
        return result
    cert_result = verify(cert, trust=trust, head=head)
    if not cert_result["ok"]:
        add("the certificate does not verify: " + "; ".join(cert_result["errors"][:2]))
        return result
    untrusted.extend(cert_result["untrusted"])

    if stmt.get("format") != RUNTIME_FORMAT:
        add(f"format must be {RUNTIME_FORMAT}")
    if stmt.get("sid") != cert.get("id"):
        add("sid does not name this certificate")
    if not isinstance(stmt.get("runtime_id"), str) or not SLUG_RE.match(stmt["runtime_id"]):
        add("runtime_id must be a slug")
    ad = stmt.get("adapter")
    if not isinstance(ad, dict) or not isinstance(ad.get("kind"), str) or not ad.get("kind"):
        add("adapter must be {kind, version?}")
    tenant = stmt.get("tenant")
    if tenant is not None and (not isinstance(tenant, str) or not tenant):
        add("tenant must be a non-empty string or null")
    if not _is_time(stmt.get("issued_at")) or not _is_time(stmt.get("expires_at")):
        add("issued_at and expires_at must be RFC 3339 UTC")
    elif stmt["expires_at"] <= stmt["issued_at"]:
        add("expires_at must be after issued_at")
    if not isinstance(cert.get("issuer"), dict) or not isinstance(stmt.get("issuer"), dict) \
            or stmt["issuer"].get("id") != cert["issuer"].get("id"):
        add("a runtime statement must be signed by the certificate's issuer")

    by_id = {}
    for k in cert.get("keys") if isinstance(cert.get("keys"), list) else []:
        if isinstance(k, dict):
            by_id[k.get("id")] = k
    endpoints = stmt.get("endpoints")
    if not isinstance(endpoints, list) or not endpoints:
        add("endpoints must be a non-empty array")
        endpoints = []
    for i, ep in enumerate(endpoints):
        where = f"endpoints[{i}]"
        if not isinstance(ep, dict) or ep.get("type") not in ENDPOINT_TYPES \
                or not isinstance(ep.get("address"), str) or not ep["address"]:
            add(f"{where} must be {{type, address}} with a known type")
            continue
        ref = ep.get("key")
        needs = ENDPOINT_KEY.get(ep["type"])
        if needs and ref is None:
            add(f"{where}: a {ep['type']} endpoint must name a {needs} key")
        if ref is not None:
            bound = by_id.get(ref)
            if bound is None:
                add(f"{where}: key {ref} is not in the certificate")
            elif needs and bound.get("type") != needs:
                add(f"{where}: a {ep['type']} endpoint cannot use a {bound.get('type')} key")

    caps_decl = cert.get("capabilities")
    perms = caps_decl.get("permissions") if isinstance(caps_decl, dict) and isinstance(caps_decl.get("permissions"), list) else []
    declared = set(p for p in perms if isinstance(p, str))
    caps = stmt.get("capabilities", [])
    if not isinstance(caps, list) or any(not isinstance(c, str) for c in caps):
        add("capabilities must be an array of strings")
    else:
        extra = sorted(set(caps) - declared)
        if extra:
            add("capabilities exceed the certificate's permissions: " + ", ".join(extra))

    h = stmt.get("hash")
    if not isinstance(h, str) or not HEX64.match(h):
        add("hash must be 64-hex")
    elif doc_hash(stmt) != h:
        add("hash does not match the canonical body")
    for path in find_secrets(_body(stmt)):
        add(f"{path} must not be present: statements carry no secrets")

    e, u, verified = issuer_check(stmt, trust, stmt.get("issued_at"))
    errors.extend(e)
    untrusted.extend(u)

    if now is None:
        untrusted.append("no current time supplied; expiry not checked")
    elif not _is_time(now):
        add("now must be RFC 3339 UTC")
    elif _is_time(stmt.get("issued_at")) and _is_time(stmt.get("expires_at")):
        if now < stmt["issued_at"]:
            untrusted.append("the statement is not valid yet")
        elif now >= stmt["expires_at"]:
            untrusted.append("the statement has expired")

    result["ok"] = not errors
    result["trusted"] = result["ok"] and verified and not untrusted
    return result


def upgrade_from_01(legacy: dict, updated: str, issuer=None) -> dict:
    """Start the next version of a sid/0.1 chain as sid/0.2 (UNSIGNED)."""
    if not isinstance(legacy, dict) or legacy.get("format") != sid.FORMAT_0_1:
        raise ValueError("upgrade_from_01 needs a sid/0.1 certificate")
    out = copy.deepcopy(legacy)
    out.pop("hash", None)
    out.pop("acting_hash", None)
    out["format"] = sid.FORMAT_0_2
    out["version"] = legacy["version"] + 1
    out["previous_version"] = legacy["version"]
    out["previous_hash"] = legacy["hash"]
    out["updated"] = updated
    if issuer:
        out["issuer"] = {"id": issuer["id"], "kid": issuer["kid"]}
    out["changelog"] = (list(legacy["changelog"]) if isinstance(legacy.get("changelog"), list) else []) + [f"v{out['version']}: upgraded to sid/0.2"]
    return out
