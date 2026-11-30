"""Offline validation for permission-verified source metadata; does not fetch or probe sources."""
from datetime import date
from urllib.parse import urlparse

REQUIRED = ("id", "url", "owner", "permission", "license", "reviewed_on", "expires_on", "redistribution")


def validate_registry(data, today=None):
    today = today or date.today()
    errors = []
    if not isinstance(data, dict) or data.get("schema_version") != 1 or not isinstance(data.get("sources"), list):
        return ["registry must have schema_version=1 and a sources list"]
    seen = set()
    for i, source in enumerate(data["sources"]):
        prefix = f"sources[{i}]"
        if not isinstance(source, dict):
            errors.append(f"{prefix}: must be an object")
            continue
        for key in REQUIRED:
            if not isinstance(source.get(key), str) or not source[key].strip():
                errors.append(f"{prefix}: missing {key}")
        sid = source.get("id")
        if isinstance(sid, str) and sid:
            if sid in seen: errors.append(f"{prefix}: duplicate id {sid}")
            seen.add(sid)
        url = source.get("url", "")
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname:
            errors.append(f"{prefix}: url must be HTTPS")
        if source.get("permission", "").lower() not in {"explicit", "license", "public-domain"}:
            errors.append(f"{prefix}: permission must document explicit, license, or public-domain basis")
        for field in ("reviewed_on", "expires_on"):
            value = source.get(field)
            try: date.fromisoformat(value)
            except (TypeError, ValueError): errors.append(f"{prefix}: {field} must be YYYY-MM-DD")
        try:
            if date.fromisoformat(source.get("expires_on", "")) < today:
                errors.append(f"{prefix}: approval expired")
        except ValueError: pass
        if source.get("redistribution", "").lower() not in {"allowed", "not-allowed", "unknown"}:
            errors.append(f"{prefix}: redistribution must be allowed, not-allowed, or unknown")
        if source.get("redistribution") != "allowed":
            errors.append(f"{prefix}: redistribution permission must be allowed before public use")
    return errors

if __name__ == "__main__":
    import json
    import sys
    from pathlib import Path
    registry_path = Path(__file__).resolve().parent.parent / "config" / "source_registry.json"
    try:
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Registry read failed: {exc}", file=sys.stderr)
        sys.exit(2)
    problems = validate_registry(registry)
    if problems:
        print("\\n".join(problems), file=sys.stderr)
        sys.exit(1)
    print("Source registry validation passed.")
