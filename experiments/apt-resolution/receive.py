"""Receive a pinned public metadata bundle without retaining remote error text."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess


def classify_error(path):
    try:
        with path.open("rb") as stream:
            body = stream.read(16385)
        if len(body) > 16384:
            return "unknown"
        value = json.loads(body)
        message = value.get("message", "") if isinstance(value, dict) else ""
        if not isinstance(message, str):
            return "unknown"
        message = message.lower()
        if message.startswith("resource not accessible"):
            return "resource-not-accessible"
        if "rate limit" in message:
            return "rate-limit"
        if message == "not found":
            return "not-found"
    except (OSError, ValueError, RecursionError):
        pass
    return "unknown"


def receive(asset_id, digest, token, directory):
    if not re.fullmatch(r"[0-9]+", asset_id) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Invalid reviewed asset identity")
    directory.mkdir(parents=True, exist_ok=True)
    body = directory / "bundle.tar"
    evidence = directory / "transfer.json"
    record = {"http_status": 0, "curl_exit_code": None,
              "transferred_bytes": 0, "error_class": "unknown"}
    evidence.write_text(json.dumps(record) + "\n")
    success = False
    try:
        try:
            result = subprocess.run([
                "curl", "--silent", "--location", "--max-time", "60",
                "--max-filesize", "33554432", "--header",
                "Authorization: Bearer " + token, "--header", "Accept: application/octet-stream",
                "https://api.github.com/repos/sitesoftllcopensource/herdrctl/releases/assets/" + asset_id,
                "--output", str(body), "--write-out", "%{http_code}",
            ], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=65, check=False)
            record["curl_exit_code"] = result.returncode
            if re.fullmatch(rb"[0-9]{3}", result.stdout):
                record["http_status"] = int(result.stdout)
        except subprocess.TimeoutExpired:
            record["curl_exit_code"] = 124
        except OSError:
            record["curl_exit_code"] = 127
        record["transferred_bytes"] = body.stat().st_size if body.exists() else 0
        if record["curl_exit_code"] == 0 and record["http_status"] == 200:
            if record["transferred_bytes"] <= 33554432:
                with body.open("rb") as stream:
                    success = hashlib.file_digest(stream, "sha256").hexdigest() == digest
            record["error_class"] = "none" if success else "digest-or-size-mismatch"
        else:
            record["error_class"] = classify_error(body)
        return success
    finally:
        evidence.write_text(json.dumps(record) + "\n")
        if not success:
            body.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(0 if receive(os.environ["ASSET_ID"], os.environ["BUNDLE_SHA256"],
                                 os.environ["GH_TOKEN"], Path("evidence")) else 1)
