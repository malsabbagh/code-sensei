"""Read-only preflight; never publishes a check, approves a PR, or merges it."""
import argparse
from datetime import datetime
import json
import re
import subprocess
import sys

REPOSITORIES = {f"malsabbagh/{name}-sensei" for name in ("code", "manager", "qa")}
OWNER = (13791232, "malsabbagh", "User")
REVIEWER = (317764649, "reviewsensei[bot]", "Bot")
APP_ID = 4619866
DECISIONS = {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}

class Hold(ValueError):
    """No positive verdict without complete, current evidence."""

def fetch_gh(path, pages=False):
    command = ["gh", "api", "--hostname", "github.com", "--method", "GET"]
    if pages:
        command += ["--paginate", "--slurp"]
    output = subprocess.run(command + [path], capture_output=True, text=True, check=True, timeout=45)
    return json.loads(output.stdout)

def nonempty(value):
    return isinstance(value, str) and bool(value)

def is_sha(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{40}", value) is not None

def actor(record):
    if isinstance(record, dict):
        identity = record.get("id"), record.get("login"), record.get("type")
        if type(identity[0]) is int and identity[0] > 0 and all(nonempty(v) for v in identity[1:]):
            return identity
    raise Hold("Unusable actor identity.")

def author(pr, repo, number, head):
    if not isinstance(pr, dict):
        raise Hold("Unusable PR identity.")
    base, proposed = pr.get("base"), pr.get("head")
    if (type(pr.get("number")) is not int or pr["number"] != number or pr.get("state") != "open"
            or pr.get("draft") is not False or not isinstance(base, dict) or base.get("ref") != "main"
            or not isinstance(base.get("repo"), dict) or base["repo"].get("full_name") != repo
            or not isinstance(proposed, dict) or proposed.get("sha") != head):
        raise Hold("PR must be open, ready for review, and on the expected main/head pair.")
    who = actor(pr.get("user"))
    if who == REVIEWER:
        raise Hold("The required native reviewer cannot independently approve its own PR.")
    return who

def approval_ids(reviews, required, head):
    """Fold the paginated snapshot once, keeping each required actor independent."""
    latest_time = {}
    latest_states = {}
    seen = set()
    for review in reviews:
        if not isinstance(review, dict):
            raise Hold("Unusable native review inventory.")
        who = actor(review.get("user"))
        if who not in required:
            continue
        state = review.get("state")
        if not nonempty(state):
            raise Hold("Incomplete native review evidence.")
        if state in {"PENDING", "COMMENTED"}:
            continue
        if state not in DECISIONS or not is_sha(review.get("commit_id")):
            raise Hold("Incomplete native review evidence.")
        if review["commit_id"] != head:
            continue
        try:
            submitted = datetime.fromisoformat(review.get("submitted_at").replace("Z", "+00:00"))
        except (AttributeError, ValueError) as exc:
            raise Hold("Cannot order native reviews reliably.") from exc
        rid = review.get("id")
        if submitted.utcoffset() is None or type(rid) is not int or rid < 1:
            raise Hold("Cannot order native reviews reliably.")
        if rid in seen:
            raise Hold("Duplicate native review in paginated inventory.")
        seen.add(rid)

        # Store all distinct states at the maximum timestamp, across every page.
        # For equivalent states only, keep the largest real review ID as receipt.
        if who not in latest_time or submitted > latest_time[who]:
            latest_time[who] = submitted
            latest_states[who] = {state: rid}
        elif submitted == latest_time[who]:
            states = latest_states[who]
            states[state] = max(rid, states.get(state, 0))

    result = {}
    for who in required:
        states = latest_states.get(who, {})
        if states.keys() != {"APPROVED"}:
            raise Hold(f"Missing unambiguous current native approval from {who[1]}.")
        result[who] = states["APPROVED"]
    return result

def check_inventory(pages):
    if not isinstance(pages, list):
        raise Hold("Unusable check-run inventory.")
    for page in pages:
        if not isinstance(page, dict) or not isinstance(page.get("check_runs"), list):
            raise Hold("Unusable check-run inventory.")
        for row in page["check_runs"]:
            if not isinstance(row, dict) or not isinstance(row.get("app"), dict):
                raise Hold("Unusable check-run inventory.")
            app = row["app"]
            if (type(app.get("id")) is not int or app["id"] <= 0 or not nonempty(app.get("slug"))
                    or not nonempty(row.get("name")) or not is_sha(row.get("head_sha"))
                    or not nonempty(row.get("status")) or "conclusion" not in row
                    or (row["conclusion"] is not None and not nonempty(row["conclusion"]))):
                raise Hold("Unusable check-run inventory.")
            yield row

def verify(repo, number, head, fetch=None):
    if not isinstance(repo, str) or repo not in REPOSITORIES or type(number) is not int or number < 1 or not is_sha(head):
        raise Hold("Provide a supported Sensei repository, positive PR number, and full lowercase head SHA.")
    fetch = fetch or fetch_gh
    prefix = f"repos/{repo}"
    path = f"{prefix}/pulls/{number}"
    initial_author = author(fetch(path), repo, number, head)
    review_pages = fetch(path + "/reviews?per_page=100", pages=True)
    if not isinstance(review_pages,list) or not all(isinstance(page,list) for page in review_pages):
        raise Hold("Unusable native review inventory.")
    required = (REVIEWER,) if initial_author == OWNER else (REVIEWER, OWNER)
    ids = approval_ids((review for page in review_pages for review in page), required, head)

    check_pages = fetch(f"{prefix}/commits/{head}/check-runs?app_id={APP_ID}&check_name=ReviewSensei"
                        "&filter=latest&per_page=100", pages=True)
    matches = [c for c in check_inventory(check_pages)
               if c["name"] == "ReviewSensei" and c["app"]["id"] == APP_ID
               and c["app"]["slug"] == "reviewsensei" and c["head_sha"] == head]
    if len(matches) != 1 or matches[0]["status"] != "completed" or matches[0]["conclusion"] != "success":
        raise Hold("Expected exactly one successful current-head check from the ReviewSensei App.")
    if author(fetch(path), repo, number, head) != initial_author:
        raise Hold("PR identity changed during the read.")
    return {"repo":repo, "pr":number, "head":head, "author":initial_author[1],
            "native_app_review_id":ids[REVIEWER], "owner_review_id":ids.get(OWNER),
            "owner_is_author":initial_author == OWNER}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--head", required=True, help="Exact expected commit, not a branch name.")
    args = parser.parse_args(argv)
    try:
        evidence = verify(args.repo, args.pr, args.head)
    except Hold as exc:
        print("HOLD:", exc, file=sys.stderr)
        return 1
    except (OSError, subprocess.SubprocessError, TypeError, ValueError, KeyError, AttributeError):
        print("HOLD: GitHub evidence could not be read or validated.", file=sys.stderr)
        return 1
    print(json.dumps(evidence, sort_keys=True))
    return 0

if __name__ == "__main__":
    sys.exit(main())
