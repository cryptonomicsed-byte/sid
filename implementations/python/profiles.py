"""profiles.py — universal core / optional profile gate of `sid/0.2`.

Mirrors `implementations/typescript/src/profiles.ts`:

    "profiles": { "eco": { "version": "0.1" } }

A core-only SID verifies with no profiles. A profile-specific top-level field
without its declared profile is rejected. Unknown profile names are errors, not
silently ignored. Handoff §4.
"""

SUPPORTED_PROFILES = ("eco", "studio/agency", "game/npc")

PROFILE_FIELDS = {
    "eco": ("eco",),
    "studio/agency": ("studio",),
    "game/npc": ("npc",),
}


def _is_object(v):
    return isinstance(v, dict)


def declared_profiles(cert):
    p = cert.get("profiles") if isinstance(cert, dict) else None
    if not _is_object(p):
        return []
    return [k for k in p if k in SUPPORTED_PROFILES]


def validate_profiles(cert):
    errors = []
    p = cert.get("profiles") if isinstance(cert, dict) else None

    if p is not None:
        if not _is_object(p):
            errors.append("profiles must be an object")
        else:
            if not p:
                errors.append("profiles must declare at least one profile")
            for name, decl in p.items():
                if name not in SUPPORTED_PROFILES:
                    errors.append(f'unknown profile "{name}"')
                    continue
                if not _is_object(decl) or not isinstance(decl.get("version"), str) or not decl["version"]:
                    errors.append(f"profiles.{name}.version is required")

    for profile, fields in PROFILE_FIELDS.items():
        declared = _is_object(p) and _is_object(p.get(profile))
        for field in fields:
            if isinstance(cert, dict) and field in cert and not declared:
                errors.append(
                    f'profile-specific field "{field}" requires declared profile "{profile}"'
                )

    return errors
