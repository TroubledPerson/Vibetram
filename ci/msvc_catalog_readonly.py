"""Read only public Microsoft catalog metadata. No package downloads or installation."""
import hashlib
import json
import os
import pathlib
import re
import urllib.parse
import urllib.request

CHANNEL = "https://aka.ms/vs/stable/channel"
HOSTS = frozenset(("aka.ms", "download.visualstudio.microsoft.com", "download.microsoft.com"))
MAX_CHANNEL = 2 * 1024 * 1024
MAX_CATALOG = 40 * 1024 * 1024
PACKAGE = re.compile(r"microsoft\.vc\..*14\.52.*(?:hostx64\.targetx64|x86\.x64|x64\.x86).*", re.I)


def check_url(url):
    u = urllib.parse.urlsplit(url)
    assert u.scheme == "https" and u.hostname in HOSTS and u.port in (None, 443)
    assert u.username is None and u.password is None and not u.fragment
    return url


class OfficialRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 4

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_manifest(url, limit):
    opener = urllib.request.build_opener(OfficialRedirect)
    with opener.open(check_url(url), timeout=20) as response:
        check_url(response.geturl())
        assert response.status == 200
        data = response.read(limit + 1)
    assert 0 < len(data) <= limit
    return data


def payload(channel):
    rows = [
        (item.get("version"), p) for item in channel["channelItems"]
        if item.get("id", "").lower() == "microsoft.visualstudio.manifests.visualstudio"
        for p in item.get("payloads", [])
        if p.get("fileName", "").lower().endswith(".vsman")
    ]
    assert len(rows) == 1, "EXPECTED_ONE_OFFICIAL_CATALOG"
    version, p = rows[0]
    assert isinstance(version, str) and re.fullmatch(r"[0-9.]{1,40}", version)
    assert type(p["size"]) is int and 0 < p["size"] <= MAX_CATALOG
    assert re.fullmatch(r"[0-9a-fA-F]{64}", p["sha256"])
    assert urllib.parse.urlsplit(check_url(p["url"])).path.lower().endswith(".vsman")
    return version, p


def inventory(catalog):
    rows = set()
    for row in catalog["packages"]:
        identifier, version = row.get("id", ""), row.get("version", "")
        if (len(identifier) <= 160 and re.fullmatch(r"[A-Za-z0-9._-]+", identifier)
                and PACKAGE.fullmatch(identifier) and re.fullmatch(r"[0-9.]{1,40}", version)):
            rows.add((identifier, version))
    assert len(rows) <= 100, "UNEXPECTED_CANDIDATE_COUNT"
    return [{"id": i, "packageVersion": v} for i, v in sorted(rows)]


def main():
    assert os.environ.get("GITHUB_REPOSITORY") == "TroubledPerson/Vibetram"
    assert os.environ.get("GITHUB_EVENT_NAME") == "push"
    assert os.environ.get("GITHUB_REF") == "refs/heads/qualification/unsigned-android-191"
    event_path = pathlib.Path(os.environ["GITHUB_EVENT_PATH"])
    assert event_path.stat().st_size <= 1024 * 1024
    event = json.loads(event_path.read_text(encoding="utf-8"))
    assert (event.get("head_commit") or {}).get("message") == "Inventory Microsoft MSVC 14.52 servicing packages [msvc-catalog-readonly]"
    assert event.get("after") == os.environ["GITHUB_SHA"]
    channel = json.loads(fetch_manifest(CHANNEL, MAX_CHANNEL))
    version, data = payload(channel)
    raw = fetch_manifest(data["url"], data["size"])
    assert len(raw) == data["size"] and hashlib.sha256(raw).hexdigest() == data["sha256"].lower(), "CATALOG_DIGEST_MISMATCH"
    result = {"catalogVersion": version, "packages": inventory(json.loads(raw)),
              "binaryVersionsVerified": False, "installedAnything": False,
              "compiledAnything": False}
    print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    main()
