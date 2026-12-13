"""HALLUX dependency check for GitHub Actions. Standard library only.

Sends each manifest to POST {endpoint}/v1/check/manifest and turns the verdicts into
workflow annotations, a job summary and a pass/fail exit code.
"""
import glob
import json
import os
import sys
import urllib.error
import urllib.request

ROOT_MANIFESTS = [
    "package.json", "pyproject.toml", "Pipfile", "Cargo.toml", "go.mod", "Gemfile",
    "composer.json", "pubspec.yaml", "mix.exs", "Dockerfile",
]
BLOCK_VERDICTS = {"absent", "phantom", "squat"}


def find_manifests():
    given = os.environ.get("HALLUX_MANIFESTS", "").split()
    if given:
        return given
    found = [m for m in ROOT_MANIFESTS if os.path.isfile(m)]
    found += sorted(glob.glob("requirements*.txt"))
    return found


def api_filename(path):
    name = os.path.basename(path)
    if name.startswith("requirements") and name.endswith(".txt"):
        return "requirements.txt"
    return name


def check(path):
    endpoint = os.environ.get("HALLUX_ENDPOINT", "https://api.blvkware.dev").rstrip("/")
    with open(path, encoding="utf-8", errors="replace") as fh:
        content = fh.read()
    body = json.dumps({"filename": api_filename(path), "content": content}).encode()
    headers = {"content-type": "application/json", "user-agent": "hallux-github-action/1.0"}
    key = os.environ.get("HALLUX_KEY", "").strip()
    if key:
        headers["authorization"] = "Bearer " + key
    req = urllib.request.Request(endpoint + "/v1/check/manifest", data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as res:
            return res.status, json.load(res)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.load(e)
        except Exception:
            return e.code, {}
    except Exception as e:  # network failure
        return 0, {"error": str(e)}


def classify(r):
    ev = r.get("evidence") or {}
    if r.get("verdict") == "absent" and ev.get("versionStatus") == "not_found":
        return "review"  # package exists; exact version string not in the registry
    if r.get("verdict") in BLOCK_VERDICTS or (r.get("risk") or {}).get("level") == "high":
        return "block"
    if (r.get("risk") or {}).get("level") == "review":
        return "review"
    if r.get("verdict") == "unknown" and r.get("reason") != "namespace_unsupported":
        return "unknown"
    return "ok"


def explain(r):
    ns = r.get("namespace", "").replace("pkg.", "")
    ev = r.get("evidence") or {}
    if r.get("verdict") == "absent" and ev.get("versionStatus") == "not_found":
        text = f"{ns}:{r['value']} exists, but version {r.get('version')} was not found as written (latest {ev.get('latestVersion')})"
    else:
        text = f"{ns}:{r['value']} is {r.get('verdict')}"
        if r.get("verdict") == "phantom":
            text += ": a name AI models invent, never published"
        elif r.get("verdict") == "squat":
            text += ": registered after models started inventing it"
        elif r.get("verdict") == "absent":
            text += ": not in the registry"
    if r.get("successor"):
        text += f". Did you mean {r['successor']}?"
    return text


def esc(s):
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main():
    manifests = find_manifests()
    fail_on = os.environ.get("HALLUX_FAIL_ON", "block").strip().lower()
    rows, counts = [], {"block": 0, "review": 0, "unknown": 0, "ok": 0}
    if not manifests:
        print("::notice::HALLUX: no supported manifest found; nothing checked.")
    for path in manifests:
        if not os.path.isfile(path):
            print(f"::warning::HALLUX: {path} not found; skipped.")
            continue
        status, body = check(path)
        if status == 402:
            print(f"::warning file={path}::HALLUX free daily allowance used up; {path} was not verified. Add an api-key: https://api.blvkware.dev/buy")
            counts["unknown"] += 1
            continue
        if status != 200:
            msg = body.get("message") or body.get("error") or f"HTTP {status}"
            print(f"::warning file={path}::HALLUX could not check {path}: {esc(str(msg))}")
            counts["unknown"] += 1
            continue
        for r in body.get("results", []):
            c = classify(r)
            counts[c] += 1
            if c == "block":
                print(f"::error file={path},title=HALLUX blocked a dependency::{esc(explain(r))}")
            elif c == "review":
                print(f"::warning file={path},title=HALLUX review::{esc(explain(r))}")
            if c != "ok":
                rows.append((path, c.upper(), explain(r)))
    checked = sum(counts.values())
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"blocked={counts['block']}\nreview={counts['review']}\nchecked={checked}\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    lines = ["## HALLUX dependency check", "",
             f"Checked {checked} dependencies in {len(manifests)} manifest(s): "
             f"{counts['block']} blocked, {counts['review']} for review, {counts['unknown']} unverified.", ""]
    if rows:
        lines += ["| Manifest | Result | Finding |", "|---|---|---|"] + [f"| `{p}` | {c} | {t.replace('|', '/')} |" for p, c, t in rows]
    lines += ["", "Existence and risk signals from [HALLUX](https://blvkware.dev/hallux/), not a security audit."]
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    failed = counts["block"] > 0 or (fail_on == "review" and counts["review"] > 0)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
