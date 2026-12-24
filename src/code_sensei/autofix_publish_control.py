"""Private operator enrollment for a dedicated, single-repository publisher."""
from __future__ import annotations

from pathlib import Path
import re
import time

from .artifact_io import read_regular, stage_regular
from .autofix_publish_contract import (
    DELEGATED, DELEGATION_DOMAIN, GRANT_DOMAIN, POLICY_DOMAIN, Keys, authenticated, exact, identity,
    positive, postimages, require, seal, sha,
)
from .autofix_publish_git import BareGitBranch
from .autofix_publish_github import GitHubAPI, GitHubBranch
from .validation import MAX_DOCUMENT_BYTES, canonical_bytes, digest, loads


def _profile(profile, selected, store_uuid, now):
    auth = selected.auth
    require(set(profile) == {
        "schema", "store_uuid", "enabled", "qualification", "route", "expires_at", "repository_id",
        "repository", "policy_sha256", "publisher_id", "committer_id", "signature_required", "signature_qualified",
        "dco_required", "coauthor", "credential", "receiver", "code_build_sha256", "review_build_sha256",
        "fence", "approval_sha256", "max_preflight_age_seconds"}
        and profile["schema"] == "sensei.autofix-publisher/1" and profile["store_uuid"] == store_uuid
        and profile["enabled"] is True and profile["qualification"] in ("synthetic", "live")
        and identity(profile["approval_sha256"]) and positive(profile["expires_at"]) and now < profile["expires_at"]
        and positive(profile["max_preflight_age_seconds"])
        and positive(profile["publisher_id"]) and positive(profile["committer_id"])
        and all(exact(profile[k], auth[k]) for k in ("route", "repository_id", "repository", "policy_sha256"))
        and all(profile[k] == selected.builds[k] for k in selected.builds)
        and all(type(profile[k]) is bool for k in ("signature_required", "signature_qualified", "dco_required")),
        "autofix_publisher_disabled")
    require(not profile["signature_required"] or profile["signature_qualified"], "autofix_signing_unqualified")
    credential = profile["credential"]
    if auth["route"] == "local":
        require(credential is None and type(profile["receiver"]) is dict, "autofix_receiver_untrusted")
    else:
        require(profile["receiver"] is None and type(credential) is dict
                and set(credential) == {"kind", "actor_id", "repositories", "permissions", "expires_at",
                                        "sha256", "membership", "approved"}
                and credential["kind"] == "fine-grained-pat" and credential["approved"] is True
                and exact(credential["actor_id"], profile["publisher_id"])
                and exact(credential["repositories"], [auth["repository_id"]])
                and credential["permissions"] == {"contents": "write", "metadata": "read", "pull_requests": "read"}
                and credential["membership"] in ("owner", "organization_member")
                and identity(credential["sha256"]) and positive(credential["expires_at"])
                and now < credential["expires_at"], "autofix_credential_unqualified")


def _grant(document, selected, profile, key, now):
    """Check the independent controller's current PR, event, policy and actor observations."""
    row = authenticated(document, key, GRANT_DOMAIN)
    auth = selected.auth
    require(set(row) == {"schema", "authorization_sha256", "profile_sha256", "previewed_at", "checked_at",
                         "expires_at", "actor_login", "review_active", "source_unchanged", "permission_current",
                         "publisher_eligible", "policy_current", "open", "protected", "base_ref", "default_ref",
                         "head_sha", "base_sha", "head_repository_id", "signoff", "coauthor_id"}
            and row["schema"] == "sensei.autofix-publish-grant/1"
            and row["authorization_sha256"] == selected.authorization_sha256
            and row["profile_sha256"] == digest(profile)
            and all(positive(row[k]) for k in ("checked_at", "expires_at"))
            and (row["previewed_at"] is None if auth["schema"] == DELEGATED else
                 positive(row["previewed_at"]) and row["previewed_at"] <= auth["confirmed_at"])
            and auth["confirmed_at"] <= row["checked_at"] <= now
            and now < row["expires_at"] <= auth["expires_at"]
            and now - row["checked_at"] <= profile["max_preflight_age_seconds"]
            and all(row[k] is True for k in ("review_active", "source_unchanged", "permission_current",
                                              "publisher_eligible", "policy_current", "open"))
            and row["protected"] is False
            and all(type(row[k]) is str and row[k] and auth["head_ref"] != row[k]
                    for k in ("base_ref", "default_ref"))
            and exact(row["head_repository_id"], auth["repository_id"]) and row["head_sha"] == auth["expected_head_sha"]
            and row["base_sha"] == selected.request["base_sha"], "autofix_grant_revoked")
    return row


def _delegation(document, selected, profile, key, grant_key):
    """Independently reconstruct the sealed initial instruction under the installed owner policy."""
    policy = authenticated(document, grant_key, POLICY_DOMAIN)
    auth = selected.auth
    require(set(policy) == {"schema", "enabled", "profile_sha256", "actor_id", "qualification_sha256",
                            "owner_opt_in_sha256", "accepted_design_sha256", "executable_sha256", "expires_at"}
            and policy["schema"] == "sensei.autofix-delegation-policy/1" and policy["enabled"] is True
            and policy["profile_sha256"] == digest(profile) and exact(policy["actor_id"], auth["actor_id"])
            and policy["qualification_sha256"] == auth["qualification_sha256"]
            and positive(policy["expires_at"]) and auth["expires_at"] <= policy["expires_at"]
            and identity(policy["executable_sha256"]), "autofix_hosted_mode_unqualified")
    pins = {k: policy[k] for k in ("owner_opt_in_sha256", "accepted_design_sha256", "qualification_sha256")}
    require(all(identity(pin) and pin != "0" * 64 for pin in pins.values())
            and len(set(pins.values())) == len(pins), "autofix_hosted_mode_unqualified")
    original = {k: profile[k] for k in ("review_build_sha256", "code_build_sha256", "qualification", "route",
                                         "publisher_id", "committer_id", "signature_required", "dco_required")}
    original.update(pins, schema="sensei.autofix-delegation/1", request=selected.request,
                    confirmed_at=auth["confirmed_at"], expires_at=auth["expires_at"],
                    executable_sha256=policy["executable_sha256"], effects=["propose", "publish"],
                    coauthor_id=None if profile["coauthor"] is None else profile["coauthor"]["id"])
    require(digest(seal(original, key, DELEGATION_DOMAIN)) == auth["delegation_sha256"],
            "autofix_hosted_mode_unqualified")


def _trailer(row, name):
    trailer = row.get("trailer")
    require(type(trailer) is str and trailer.isprintable() and len(trailer) <= 256
            and re.fullmatch(name + r": [^<>]+ <[^<>\s@]+@[^<>\s@]+>", trailer),
            "autofix_attribution_unverified")
    return trailer


def _message(selected, profile, grant):
    lines = ["Apply verified PR repair", "", "CodeSensei-Role: implementation",
             "CodeSensei-Operation: " + selected.auth["operation_key"],
             "CodeSensei-Authorization: " + selected.authorization_sha256]
    signoff = grant["signoff"]
    require(not profile["dco_required"] or signoff is not None, "autofix_dco_unavailable")
    if signoff is not None:
        require(type(signoff) is dict and set(signoff) ==
                {"actor_id", "authorization_sha256", "certification_sha256", "trailer"}
                and exact(signoff["actor_id"], profile["publisher_id"])
                and signoff["authorization_sha256"] == selected.authorization_sha256
                and identity(signoff["certification_sha256"]), "autofix_dco_unavailable")
        lines.append(_trailer(signoff, "Signed-off-by"))
    coauthor = profile["coauthor"]
    if coauthor is None:
        require(grant["coauthor_id"] is None, "autofix_linkage_unqualified")
    else:
        require(type(coauthor) is dict and set(coauthor) == {"id", "owner_verification_sha256", "trailer"}
                and identity(coauthor["owner_verification_sha256"]) and positive(coauthor["id"])
                and coauthor["id"] != profile["publisher_id"] and exact(grant["coauthor_id"], coauthor["id"]),
                "autofix_linkage_unqualified")
        lines.append(_trailer(coauthor, "Co-authored-by"))
    return "\n".join(lines)


class Controller:
    """Only an administrator can provision these files. No enrollment or fallback CLI."""

    def __init__(self, store):
        self.store = store
        self.root = store.root / "autofix-publisher"
        self._require_dedicated_state()
        self.keys = Keys(*(read_regular(self.root, name + ".key", private=True, max_bytes=64)
                           for name in ("proposal", "authorization", "evidence", "grant", "receipt")))

    def _require_dedicated_state(self):
        # Both current provider settings and retained configuration, runs
        # and control records belong to the implementation owner.
        require(self.root.is_dir() and not self.root.is_symlink()
                and not self.store.db.execute(
                    "SELECT 1 FROM settings WHERE name LIKE 'provider:%' OR name LIKE 'provider-%' LIMIT 1"
                ).fetchone(), "autofix_publisher_disabled")

    def read(self, name):
        return loads(read_regular(self.root, name, private=True, max_bytes=MAX_DOCUMENT_BYTES))

    def delegation_key(self):
        key = read_regular(self.root, "delegation.key", private=True, max_bytes=64)
        self.keys.require_delegation_key(key)
        return key

    def profile(self, selected):
        self._require_dedicated_state()
        profile = self.read("profile.json")
        _profile(profile, selected, self.store.store_uuid, int(time.time()))
        return profile

    def prepare(self, selected):
        profile = self.profile(selected)
        now = int(time.time())
        require(selected.auth["confirmed_at"] <= now < selected.auth["expires_at"], "autofix_confirmation_expired")
        if selected.auth["schema"] == DELEGATED:
            _delegation(self.read("delegation.json"), selected, profile, self.delegation_key(), self.keys.grant)
        grant = _grant(self.read(selected.authorization_sha256 + ".grant"), selected, profile, self.keys.grant, now)
        files = postimages(self.read(selected.auth["proposal_digest"] + ".postimages"), selected, self.keys.evidence,
                           "local" if profile["route"] == "local" else profile["qualification"])
        intent = {"auth": selected.auth, "authorization_sha256": selected.authorization_sha256,
                  "profile_sha256": digest(profile), "grant_sha256": digest(grant),
                  "message": _message(selected, profile, grant), "candidate_files": selected.verification["candidate_files"],
                  "dco": "authorized" if grant["signoff"] is not None else "absent",
                  "coauthor_id": grant["coauthor_id"], "publisher_id": profile["publisher_id"],
                  "committer_id": profile["committer_id"], "signature_required": profile["signature_required"],
                  "qualification": profile["qualification"]}
        return profile, grant, intent, files

    def branch(self, selected, profile):
        self._require_dedicated_state()
        if profile["route"] == "local":
            config = profile["receiver"]
            root = Path(config["path"])
            require(not root.resolve().is_relative_to(self.store.root.resolve()) and
                    not self.store.root.resolve().is_relative_to(root.resolve()), "autofix_receiver_untrusted")
            return BareGitBranch(root, identity_sha256=config["identity_sha256"], signer=config["signer"])
        require(profile["qualification"] == "live", "autofix_hosted_unqualified")

        def credential():
            require(exact(self.profile(selected), profile), "autofix_publisher_disabled")
            return read_regular(self.root, "publisher.pat", private=True, max_bytes=256,
                                expected_sha256=profile["credential"]["sha256"])

        return GitHubBranch(GitHubAPI(credential))

    def fence(self, profile, key, sealed_intent, *, create):
        root = Path(profile["fence"])
        require(root.is_absolute() and root.resolve() == root and root.is_dir()
                and not root.is_relative_to(self.store.root.resolve())
                and not self.store.root.resolve().is_relative_to(root), "autofix_fence_unavailable")
        raw = canonical_bytes(sealed_intent)
        if create:
            stage_regular(root, key, raw, expected_sha256=sha(raw))
        read_regular(root, key, private=True, max_bytes=len(raw), expected_bytes=len(raw),
                     expected_sha256=sha(raw), expected_mode=0o400)
