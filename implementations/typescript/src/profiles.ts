/**
 * profiles.ts — the universal core / optional profile gate of `sid/0.2`.
 *
 * Handoff §4: a core-only SID must verify without any profile; a
 * profile-specific field without its declared profile must be rejected.
 *
 * A declaration lives in `cert.profiles`:
 *
 *   "profiles": { "eco": { "version": "0.1" } }
 *
 * and a profile-specific field lives at the top level under the name mapped
 * below. Declarations are versioned and closed: an unknown profile name is an
 * error, never silently ignored — otherwise a typo would disable the gate.
 * Mirrors `implementations/python/profiles.py`.
 */

export const SUPPORTED_PROFILES = ["eco", "studio/agency", "game/npc"] as const;

/** profile name -> the top-level field(s) it authorizes. */
export const PROFILE_FIELDS: Record<string, string[]> = {
  eco: ["eco"],
  "studio/agency": ["studio"],
  "game/npc": ["npc"],
};

const isObject = (v: any): boolean => v !== null && typeof v === "object" && !Array.isArray(v);

/** Returns the list of declared, known profiles (used by emitters). */
export function declaredProfiles(cert: any): string[] {
  const p = cert && cert.profiles;
  if (!isObject(p)) return [];
  return Object.keys(p).filter((k) => (SUPPORTED_PROFILES as readonly string[]).includes(k));
}

/** Validate `profiles` and the declared-profile gate. Returns every error. */
export function validateProfiles(cert: any): string[] {
  const errors: string[] = [];
  const p = cert ? cert.profiles : undefined;

  if (p !== undefined) {
    if (!isObject(p)) {
      errors.push("profiles must be an object");
    } else {
      const keys = Object.keys(p);
      if (keys.length === 0) errors.push("profiles must declare at least one profile");
      for (const name of keys) {
        if (!(SUPPORTED_PROFILES as readonly string[]).includes(name)) {
          errors.push(`unknown profile "${name}"`);
          continue;
        }
        const decl = p[name];
        if (!isObject(decl) || typeof decl.version !== "string" || !decl.version) {
          errors.push(`profiles.${name}.version is required`);
        }
      }
    }
  }

  for (const [profile, fields] of Object.entries(PROFILE_FIELDS)) {
    const declared = isObject(p) && isObject(p[profile]);
    for (const field of fields) {
      if (cert && cert[field] !== undefined && !declared)
        errors.push(`profile-specific field "${field}" requires declared profile "${profile}"`);
    }
  }

  return errors;
}
