"""Read-only EOS observations with no raw CLI output or cryptographic values."""

import collections
import json
import re
import shutil
import subprocess
import sys


BOOL_FIELDS = {
    "enabled", "supported", "capable", "licensed", "valid", "active", "operational",
    "macseccapable", "macsecsupported", "macsecenabled",
}
NUMBER_FIELDS = {"uptime", "pid", "restarts", "numrestarts", "lastexitcode"}
STATE_FIELDS = {"state", "status", "operstate", "licensestatus", "licensestate", "agentstate"}
STATES = {
    "running", "stopped", "starting", "exited", "fatal", "active", "inactive",
    "valid", "invalid", "enabled", "disabled", "expired", "supported", "unsupported",
    "licensed", "unlicensed", "notrunning", "notsupported",
}
MACSEC_FIELDS = {"macsec", "macsecurity", "macseccapable", "macsecsupported", "macsecsupport", "macseclicense"}
LOG_PATTERNS = {
    "macsec_unsupported": r"\bmacsec\b.{0,80}\b(?:not supported|unsupported|not capable)\b",
    "interface_unsupported": r"\b(?:interface|port)\b.{0,80}\b(?:not supported|unsupported|not capable)\b",
    "license_rejected": r"\blicen[sc]e\b.{0,80}\b(?:missing|invalid|expired|required|failed|disabled)\b",
    "key_format": r"\b(?:cak|ckn|key)\b.{0,60}\b(?:length|format|invalid|decode|decrypt)\b",
    "cipher_unsupported": r"\bcipher\b.{0,60}\b(?:invalid|unsupported|not supported)\b",
    "profile_missing": r"\bprofile\b.{0,60}\b(?:missing|not found|unknown)\b",
    "mka_start_failure": r"\bmka\b.{0,80}\b(?:failed|failure|unable|error)\b",
    "socket_or_namespace_error": r"\b(?:socket|namespace|netns)\b.{0,80}\b(?:failed|failure|error|denied)\b",
    "agent_crash": r"\b(?:segfault|segmentation fault|fatal|exception|out of memory)\b",
    "eapol_drop": r"\beapol\b.{0,80}\b(?:drop|dropped|discard|discarded)\b",
}


def _name(value):
    return re.sub(r"[^a-z]", "", value.lower())


def _objects(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _objects(child)
    elif isinstance(value, list):
        for child in value:
            yield from _objects(child)


def safe_fields(value):
    observations = []
    unrecognized = 0
    for obj in _objects(value):
        for key, item in obj.items():
            key = _name(key)
            if key in BOOL_FIELDS and isinstance(item, bool):
                observations.append({"field": key, "value": item})
            elif key in NUMBER_FIELDS and type(item) in (int, float) and 0 <= item <= 10**12:
                observations.append({"field": key, "value": item})
            elif key in STATE_FIELDS:
                state = _name(item) if isinstance(item, str) else None
                if state in STATES:
                    observations.append({"field": key, "value": state})
                else:
                    unrecognized += 1
    return {
        "coverage": "reported_fields_only" if observations else "not_reported",
        "observations": observations[:64],
        "observations_truncated": len(observations) > 64,
        "unrecognized_state_values": unrecognized,
    }


def macsec_fields(value):
    sections = []
    for obj in _objects(value):
        for key, item in obj.items():
            if _name(key) in MACSEC_FIELDS:
                sections.append({key: item})
        if any(isinstance(obj.get(key), str) and
               re.search(r"\bmacsec\b", obj[key], re.IGNORECASE)
               for key in ("name", "feature", "licenseType")):
            sections.append(obj)
    return {
        "macsec_records_found": len(sections),
        **safe_fields(sections),
    }


def log_counts(text):
    lines = text.splitlines()
    counts = collections.Counter()
    error_lines = 0
    for line in lines[-200:]:
        if re.search(r"\b(?:error|warning|fatal|exception)\b|%[A-Z0-9_]+-[0-4]-", line, re.IGNORECASE):
            error_lines += 1
        for name, pattern in LOG_PATTERNS.items():
            if re.search(pattern, line, re.IGNORECASE):
                counts[name] += 1
    return {
        "lines_available": len(lines),
        "lines_scanned": min(len(lines), 200),
        "truncated": len(lines) > 200,
        "error_or_warning_lines": error_lines,
        "category_line_counts": {name: counts[name] for name in LOG_PATTERNS},
    }


def collect(port):
    if not re.fullmatch(r"Ethernet[0-9]+(?:[/.][0-9]+)*", port):
        return {"collection_status": "failed", "error": "invalid_physical_interface", "commands": []}
    executable = shutil.which("FastCli")
    if executable is None:
        return {"collection_status": "failed", "error": "fastcli_unavailable", "commands": []}
    commands = [
        ("agent_uptime", "show agent Macsec uptime | json", safe_fields),
        ("agent_logs", "show agent Macsec logs", None),
        ("interface_capabilities", "show interfaces {} capabilities | json".format(port), macsec_fields),
        ("license", "show license | json", macsec_fields),
    ]
    results = []
    for label, command, projection in commands:
        result = {"probe": label}
        try:
            response = subprocess.run(
                [executable, "-p", "15", "-c", command], capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=10)
        except subprocess.TimeoutExpired:
            result["status"] = "timeout"
        except OSError as error:
            result.update(status="os_error", errno=error.errno)
        else:
            result["returncode"] = response.returncode
            result["decoding_replacements"] = response.stdout.count("\ufffd") + response.stderr.count("\ufffd")
            text = response.stdout + "\n" + response.stderr
            if response.returncode:
                result.update(status="command_failed", diagnostic_counts=log_counts(text))
            elif re.search(r"(?im)^%\s*(?:Invalid input|Invalid command|Incomplete command|"
                           r"Ambiguous command|Unrecognized command|Error:)", text):
                result.update(status="cli_error", diagnostic_counts=log_counts(text))
            elif re.search(r"(?im)^(?:%\s*)?Agent\s+['\"]?Macsec['\"]?\s+is not running\b", text):
                result["status"] = "agent_unavailable"
            elif not text.strip():
                result["status"] = "empty_response"
            elif projection is None:
                result.update(status="collected", diagnostic_counts=log_counts(text))
            else:
                try:
                    value = json.loads(response.stdout)
                except json.JSONDecodeError:
                    result.update(status="invalid_json", diagnostic_counts=log_counts(text))
                else:
                    if not isinstance(value, (dict, list)):
                        result["status"] = "unexpected_json_shape"
                    else:
                        result.update(status="collected", **projection(value))
        results.append(result)
    collected = sum(item["status"] == "collected" for item in results)
    status = "complete" if collected == len(results) else "partial_failure" if collected else "failed"
    return {"collection_status": status, "commands": results}


def main():
    if len(sys.argv) != 2:
        result = {"collection_status": "failed", "error": "invalid_arguments", "commands": []}
    else:
        result = collect(sys.argv[1])
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
