"""Exact entry for the approved branch-only unsigned qualification."""
import json, os, pathlib, re

BRANCH = "refs/heads/qualification/unsigned-android-191"
MESSAGE = "Qualify Vibetram unsigned Android [branch-unsigned-trial-191]"


def allowed(event_name, repository, ref, message, sha, event_sha):
    return (event_name == "push" and repository == "TroubledPerson/Vibetram"
            and ref == BRANCH and message == MESSAGE
            and isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha) is not None
            and sha == event_sha)


def require_branch_entry():
    assert os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true"
    path = pathlib.Path(os.environ["GITHUB_EVENT_PATH"])
    assert path.stat().st_size <= 1048576, "BRANCH_EVENT_SIZE"
    event = json.loads(path.read_text(encoding="utf-8"))
    assert event.get("ref") == BRANCH and event.get("deleted") is False
    assert allowed(os.environ.get("GITHUB_EVENT_NAME"), os.environ.get("GITHUB_REPOSITORY"),
                   os.environ.get("GITHUB_REF"), (event.get("head_commit") or {}).get("message"),
                   os.environ.get("GITHUB_SHA"), event.get("after")), "BRANCH_UNSIGNED_ENTRY_REQUIRED"
