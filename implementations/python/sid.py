#!/usr/bin/env python3
"""sid/0.1 and sid/0.2 verifier — the Python reference implementation.

Mirrors `implementations/typescript/src/sid.ts` rule for rule. Both must return
the same verdict for the same certificate; `conformance/vectors.json` is the
shared proof of that.

Rules are data-only on purpose: no Odù corpus, no network, no clock. A verifier
that needs the corpus cannot check a certificate it received from someone else.

    from sid import verify_sid
    r = verify_sid(cert)            # -> {"ok": bool, "errors": [str]}
    r = verify_sid(cert, previous)  # also checks the chain link

A sid/0.1 document is checked by exactly the sid/0.1 rules: every 0.2 rule is
gated on `format == "sid/0.2"`. This module decides `ok`; whether a document
is TRUSTED is decided by trust.py.
"""
import re

import sigs
from canonical import acting_hash, canonical_hash, canonical_json
from character import validate_character, validate_bindings
from keys import validate_keys
from profiles import validate_profiles

FORMAT_0_1 = "sid/0.1"
FORMAT_0_2 = "sid/0.2"
FORMATS = (FORMAT_0_1, FORMAT_0_2)
LATEST_FORMAT = FORMAT_0_2
#: Legacy alias for the format sid/0.1 shipped with.
FORMAT = FORMAT_0_1
#: What a document WITHOUT `format` is taken to be by emitters: the pre-0.2 shape.
DEFAULT_FORMAT = FORMAT_0_1
BIRTH_EVENT_KIND = 30401
ACTING_KEYS = ["identity", "capabilities", "memory", "lifecycle", "status", "character", "bindings", "keys"]
STATUSES = ["cast", "live", "suspended", "retired"]

HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}\Z")
ID_RE = re.compile(r"^sid_[a-z0-9][a-z0-9-]*$")
SECRETS = ["seed", "mnemonic", "private_key", "nsec", "secret"]
#: Key names that must never appear anywhere in a sid/0.2 document.
SECRET_KEYS = ("seed", "mnemonic", "private_key", "nsec", "secret", "secret_key")
#: sid/0.2 timestamps: RFC 3339, UTC, whole seconds. String order = time order.
TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


def _is_time(v):
    return isinstance(v, str) and bool(TIME_RE.match(v))


def sid_hash(cert):
    """canonical_hash, except that for sid/0.2 the issuer's `proof` is left out:
    it is a signature over this hash, so it cannot be inside it."""
    if isinstance(cert, dict) and cert.get("format") == FORMAT_0_2 and "proof" in cert:
        return canonical_hash({k: v for k, v in cert.items() if k != "proof"})
    return canonical_hash(cert)


def issue_message(fmt, doc_hash):
    """The message an issuer signs: `<format>\\nissue\\n<hash>`."""
    return f"{fmt}\nissue\n{doc_hash}"


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _finalize(cert):
    """Fill only absent v1 defaults, then acting_hash, then hash."""
    c = {k: v for k, v in cert.items()}
    if c.get("version") == 1:
        c.setdefault("previous_version", None)
        if c.get("previous_hash") is None:
            c["previous_hash"] = "none"
    c["acting_hash"] = acting_hash(c)
    c["hash"] = sid_hash(c)
    return c


def verify_sid(cert, previous=None):
    errors = []
    add = errors.append

    if not isinstance(cert, dict):
        return {"ok": False, "errors": ["not an object"]}

    if cert.get("format") not in FORMATS:
        add(f"format must be one of {', '.join(FORMATS)}")
    if not isinstance(cert.get("id"), str) or not ID_RE.match(cert["id"]):
        add("id must match sid_<slug>")
    if not _is_int(cert.get("version")) or cert["version"] < 1:
        add("version must be an integer >= 1")
    if cert.get("status") not in STATUSES:
        add("status must be cast|live|suspended|retired")
    if not isinstance(cert.get("born_at"), str) or not cert["born_at"]:
        add("born_at is required")

    ident = cert.get("identity")
    if not isinstance(ident, dict):
        add("identity is required")
    else:
        if ident.get("type") != "agent":
            add('identity.type must be "agent"')
        # sid/0.1: the Odu fields are required. sid/0.2: optional (the core must
        # work without any ecosystem), but all-or-nothing and still consistent.
        p, s = ident.get("odu_primary"), ident.get("odu_secondary")
        odu_present = any(ident.get(k) is not None for k in ("odu_primary", "odu_secondary", "odu_link"))
        if cert.get("format") != FORMAT_0_2 or odu_present:
            if not _is_int(p) or not 0 <= p <= 255:
                add("identity.odu_primary must be 0-255")
            if not _is_int(s) or not 0 <= s <= 255:
                add("identity.odu_secondary must be 0-255")
            if _is_int(p) and _is_int(s):
                expected = (p << 8) | s
                if ident.get("odu_link") != expected:
                    add(f"identity.odu_link {ident.get('odu_link')} != (odu_primary<<8|odu_secondary) {expected}")
        cal = ident.get("calabash")
        if cal is not None:
            if not isinstance(cal, dict):
                add("identity.calabash must be an object")
            else:
                if not all(_is_int(cal.get(k)) for k in ("id", "top", "bottom")):
                    add("identity.calabash id/top/bottom must be integers")
                elif (cal["id"], cal["top"], cal["bottom"]) != (
                    ident.get("odu_link"),
                    ident.get("odu_primary"),
                    ident.get("odu_secondary"),
                ):
                    add(
                        "identity.calabash {}/{}/{} disagrees with the Odu fields {}/{}/{}".format(
                            cal["id"], cal["top"], cal["bottom"],
                            ident.get("odu_link"), ident.get("odu_primary"), ident.get("odu_secondary"),
                        )
                    )
                if not isinstance(cal.get("vessel"), str) or not cal["vessel"]:
                    add("identity.calabash.vessel must name one of the 16 Action Vessels")

    if cert.get("format") == FORMAT_0_2:
        if "character" in cert:
            for e in validate_character(cert["character"]):
                add(e)
        if "bindings" in cert:
            for e in validate_bindings(cert["bindings"]):
                add(e)
        for e in validate_profiles(cert):
            add(e)
        for e in _verify_02(cert, previous):
            add(e)
    elif isinstance(previous, dict) and previous.get("format") == FORMAT_0_2:
        add("a sid/0.1 version cannot follow a sid/0.2 version")

    h = cert.get("hash")
    if not isinstance(h, str) or not HEX64.match(h):
        add("hash must be 64-hex")
    elif sid_hash(cert) != h:
        add("hash does not match the canonical body")
    a = cert.get("acting_hash")
    if not isinstance(a, str) or not HEX64.match(a):
        add("acting_hash must be 64-hex")
    elif acting_hash(cert) != a:
        add("acting_hash does not match the acting keys")

    if cert.get("version") == 1:
        if "previous_version" in cert and cert["previous_version"] is not None:
            add("v1 must have previous_version = null")
        if cert.get("previous_hash") not in ("none", None):
            add('v1 must have previous_hash = "none"')
    elif _is_int(cert.get("version")):
        if cert.get("previous_version") != cert["version"] - 1:
            add("previous_version must be version - 1")
        if not isinstance(cert.get("previous_hash"), str) or not HEX64.match(cert["previous_hash"]):
            add("previous_hash must be 64-hex for v>1")

    if previous is not None:
        if cert.get("previous_hash") != previous.get("hash"):
            add("previous_hash does not match the hash of the supplied previous version")
        if cert.get("version") != (previous.get("version") or 0) + 1:
            add("version is not previous.version + 1")

    life = cert.get("lifecycle") or {}
    if isinstance(life, dict) and life.get("state") is not None and life.get("state") != cert.get("status"):
        add("lifecycle.state must equal status")

    t = cert.get("time")
    if isinstance(t, dict):
        if t.get("anchored") is True and not t.get("ots_proof"):
            add("time.anchored = true requires time.ots_proof")
        if t.get("anchored") is True and t.get("ots_status") != "complete":
            add('time.anchored = true requires time.ots_status = "complete"')
        if t.get("anchored") is True and t.get("clock_source") != "okf":
            add('time.anchored = true requires time.clock_source = "okf"')
        cal = t.get("calendar")
        if cal is not None:
            if not isinstance(cal, dict):
                add("time.calendar must be an object")
            else:
                for k in ("epoch", "cycle", "phase"):
                    v = cal.get(k)
                    if not _is_int(v) or v < 0:
                        add(f"time.calendar.{k} must be a non-negative integer")

    for forbidden in SECRETS:
        for section in ("genesis", "identity"):
            sec = cert.get(section)
            if isinstance(sec, dict) and forbidden in sec:
                add(f"{section} must not carry {forbidden}")
    # sid/0.2: no key material anywhere in character or bindings either.
    if cert.get("format") == FORMAT_0_2:
        for section in ("character", "bindings"):
            for leaf in _forbidden_leaves(cert.get(section)):
                add(f"{section} must not carry {leaf}")

    return {"ok": not errors, "errors": errors}


def find_secrets(node, path=""):
    """Every key path in `node` whose name is a secret."""
    found = []
    if isinstance(node, dict):
        for k, v in node.items():
            here = f"{path}.{k}" if path else k
            if k in SECRET_KEYS:
                found.append(here)
            found.extend(find_secrets(v, here))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            found.extend(find_secrets(v, f"{path}[{i}]"))
    return found


def _verify_02(cert, previous):
    """The structural rules sid/0.2 adds. Signature TRUST is decided in trust.py;
    only the shape of `issuer`/`proof` is checked here."""
    errors = []
    add = errors.append
    i = cert.get("identity")
    if isinstance(i, dict):
        if not isinstance(i.get("name"), str) or not i["name"]:
            add("identity.name is required")
        par = i.get("parent")
        if par is not None and (not isinstance(par, str) or not ID_RE.match(par)):
            add("identity.parent must be a sid id or null")
    if not _is_time(cert.get("born_at")):
        add("born_at must be RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ)")
    if not _is_time(cert.get("updated")):
        add("updated must be RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ)")
    elif _is_time(cert.get("born_at")) and cert["updated"] < cert["born_at"]:
        add("updated must not be before born_at")

    life = cert.get("lifecycle")
    if not isinstance(life, dict):
        add("lifecycle is required")
    else:
        if "state" not in life:
            add("lifecycle.state is required")
        h = life.get("history", [])
        if not isinstance(h, list) or any(
            not isinstance(e, dict) or e.get("state") not in STATUSES or not _is_time(e.get("at")) for e in h
        ):
            add("lifecycle.history must be an array of {state, at}")

    if "issuer" in cert or "proof" in cert:
        iss, pr = cert.get("issuer"), cert.get("proof")
        if not isinstance(iss, dict) or not isinstance(iss.get("id"), str) or not iss.get("id") \
                or not isinstance(iss.get("kid"), str) or not iss.get("kid"):
            add("issuer must be {id, kid}")
        if not isinstance(pr, dict) or pr.get("alg") not in sigs.ALGS \
                or not isinstance(pr.get("signature"), str) or not HEX128.match(pr["signature"]):
            add("proof must be {alg, signature} with a supported alg and a 128-hex signature")
        if isinstance(iss, dict) and isinstance(i, dict) and isinstance(i.get("issuer"), str) and i["issuer"] \
                and i["issuer"] != iss.get("id"):
            add("identity.issuer must equal issuer.id when both are present")

    if "keys" in cert:
        for e in validate_keys(cert.get("id"), cert["keys"]):
            add(e)

    body = {k: v for k, v in cert.items() if k not in ("hash", "proof") and not k.startswith("_")}
    for path in find_secrets(body):
        add(f"{path} must not be present: a SID carries no secrets")

    if isinstance(previous, dict):
        if previous.get("id") != cert.get("id"):
            add("id differs from the previous version")
        if previous.get("born_at") != cert.get("born_at"):
            add("born_at differs from the previous version")
        if previous.get("status") == "retired":
            add("the previous version is retired; nothing may follow it")
        if isinstance(previous.get("issuer"), dict):
            if not isinstance(cert.get("issuer"), dict):
                add("a signed chain cannot drop its issuer")
            elif cert["issuer"].get("id") != previous["issuer"].get("id"):
                add("issuer.id differs from the previous version")
        if _is_time(previous.get("updated")) and _is_time(cert.get("updated")) and cert["updated"] < previous["updated"]:
            add("updated is before the previous version's")
        pl = previous.get("lifecycle")
        ph = pl.get("history") if isinstance(pl, dict) and isinstance(pl.get("history"), list) else []
        ch = life.get("history") if isinstance(life, dict) and isinstance(life.get("history"), list) else []
        if len(ph) > len(ch) or any(canonical_json(e) != canonical_json(ch[k]) for k, e in enumerate(ph)):
            add("lifecycle.history does not extend the previous version's history")
    return errors


def _forbidden_leaves(v, seen=None):
    """Every forbidden key name found anywhere inside a section (nested included)."""
    if seen is None:
        seen = []
    if not isinstance(v, (dict, list)):
        return seen
    if isinstance(v, list):
        for x in v:
            _forbidden_leaves(x, seen)
        return seen
    for k, val in v.items():
        if k in SECRETS:
            seen.append(k)
        else:
            _forbidden_leaves(val, seen)
    return seen
