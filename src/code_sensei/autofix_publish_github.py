"""GitHub.com transport for a separately enrolled, isolated publisher.

Only fixed HTTPS routes. No environment fallback, redirects, retries, shell,
checkout, provider, signing key discovery or user-supplied GraphQL documents.
"""
from __future__ import annotations

import base64
import http.client
import re
from urllib.parse import quote

from .autofix_publish_contract import exact, identity, require
from .validation import MAX_DOCUMENT_BYTES, canonical_bytes, loads

_MUTATION = """mutation Autofix($input:CreateCommitOnBranchInput!) {
  createCommitOnBranch(input:$input) { clientMutationId commit { oid } }
}"""
_HISTORY = """query AutofixHistory($owner:String!, $name:String!, $oid:GitObjectID!) {
  repository(owner:$owner,name:$name) { databaseId object(oid:$oid) {
    ... on Commit { history(first:64) { nodes {
      oid message tree { oid } parents(first:2) { nodes { oid } }
      author { user { databaseId } } committer { user { databaseId } }
      signature { isValid wasSignedByGitHub }
      authors(first:3) { nodes { user { databaseId } } }
    } } }
  } }
}"""


class GitHubAPI:
    def __init__(self, read_credential):
        self._read = read_credential

    def __call__(self, method, path, body=None):
        credential = self._read()
        require(type(credential) is bytes and re.fullmatch(rb"github_pat_[a-zA-Z0-9_]+", credential),
                "autofix_credential_unqualified")
        headers = {"Authorization": "Bearer " + credential.decode("ascii"),
                   "Accept": "application/vnd.github+json", "Content-Type": "application/json",
                   "User-Agent": "CodeSensei-isolated-publisher"}
        connection = http.client.HTTPSConnection("api.github.com", timeout=15)
        try:
            connection.request(method, path, body=None if body is None else canonical_bytes(body), headers=headers)
            response = connection.getresponse()
            require(response.status == 200, "autofix_github_unavailable")
            value = loads(response.read(MAX_DOCUMENT_BYTES + 1))
            require("errors" not in value, "autofix_github_unavailable")
            return value
        finally:
            connection.close()


def _path(auth):
    return "/repos/" + auth["repository"]


def _eligible(api, auth, login, user_id, pr_author):
    require(type(login) is str and re.fullmatch("[a-zA-Z0-9-]{1,39}", login), "autofix_actor_unverified")
    row = api("GET", _path(auth) + "/collaborators/" + login + "/permission")
    account = row["user"]
    require(account["type"] == "User" and exact(account["id"], user_id)
            and (row["role_name"] in ("admin", "maintain")
                 or exact(user_id, pr_author) and row["permission"] in ("write", "admin")),
            "autofix_permission_revoked")


def _pull(api, auth):
    row = api("GET", _path(auth) + "/pulls/" + str(auth["pull_request"]))
    head = row["head"]
    require(exact(row["number"], auth["pull_request"]) and head["ref"] == auth["head_ref"]
            and exact(head["repo"]["id"], auth["repository_id"])
            and exact(row["base"]["repo"]["id"], auth["repository_id"]), "autofix_target_changed")
    return row


class GitHubBranch:
    def __init__(self, api):
        self.api = api

    def preflight(self, selected, profile, grant):
        auth = selected.auth
        repo = self.api("GET", _path(auth))
        viewer = self.api("GET", "/user")
        pr = _pull(self.api, auth)
        require(viewer["type"] == "User" and exact(viewer["id"], profile["publisher_id"])
                and repo["full_name"] == auth["repository"] and exact(repo["id"], auth["repository_id"])
                and repo["permissions"]["push"] is True and repo["archived"] is False
                and repo["disabled"] is False, "autofix_publisher_unverified")
        membership = profile["credential"]["membership"]
        require(membership == "owner" and exact(repo["owner"]["id"], viewer["id"])
                or membership == "organization_member" and repo["owner"]["type"] == "Organization",
                "autofix_credential_unqualified")
        require(pr["state"] == "open" and pr["merged"] is False
                and pr["base"]["ref"] == grant["base_ref"] and repo["default_branch"] == grant["default_ref"]
                and pr["base"]["sha"] == selected.request["base_sha"]
                and pr["head"]["sha"] == auth["expected_head_sha"]
                and auth["head_ref"] not in (repo["default_branch"], pr["base"]["ref"]),
                "autofix_stale_target")
        _eligible(self.api, auth, viewer["login"], viewer["id"], pr["user"]["id"])
        _eligible(self.api, auth, grant["actor_login"], auth["actor_id"], pr["user"]["id"])
        branch = self.api("GET", _path(auth) + "/branches/" + quote(auth["head_ref"], safe=""))
        require(branch["name"] == auth["head_ref"] and branch["protected"] is False
                and branch["commit"]["sha"] == auth["expected_head_sha"], "autofix_stale_target")
        require(all(row["mode"] == "100644" for row in selected.verification["candidate_files"]),
                "autofix_hosted_mode_unqualified")

    def send(self, intent, files, *, recheck):
        auth = intent["auth"]
        headline, body = intent["message"].split("\n\n", 1)
        mutation = {"clientMutationId": auth["operation_key"],
                    "branch": {"repositoryNameWithOwner": auth["repository"], "refName": auth["head_ref"]},
                    "expectedHeadOid": auth["expected_head_sha"], "message": {"headline": headline, "body": body},
                    "fileChanges": {"additions": [{"path": path, "contents": base64.b64encode(raw).decode("ascii")}
                                                  for path, raw in sorted(files.items())]}}
        recheck()
        response = self.api("POST", "/graphql", {"query": _MUTATION, "variables": {"input": mutation}})
        result = response["data"]["createCommitOnBranch"]
        require(result["clientMutationId"] == auth["operation_key"] and identity(result["commit"]["oid"], 40),
                "autofix_acknowledgement_missing")
        return result["commit"]["oid"]

    def head(self, auth):
        oid = _pull(self.api, auth)["head"]["sha"]
        require(identity(oid, 40), "autofix_head_unavailable")
        return oid

    def lookup(self, intent, start):
        auth = intent["auth"]
        owner, name = auth["repository"].split("/")
        response = self.api("POST", "/graphql", {"query": _HISTORY,
                            "variables": {"owner": owner, "name": name, "oid": start}})
        repo = response["data"]["repository"]
        require(exact(repo["databaseId"], auth["repository_id"]), "autofix_target_changed")
        nodes = repo["object"]["history"]["nodes"]
        require(nodes and nodes[0]["oid"] == start, "autofix_history_unavailable")
        result = []
        # The reconciler selects the acknowledged OID or a unique operation
        # trailer. Preserve the observed rows even if the message changed.
        for row in nodes:
            signature = row["signature"]
            signed = signature and signature["isValid"] is True and signature["wasSignedByGitHub"] is True
            author = (row["author"] or {}).get("user") or {}
            committer = (row["committer"] or {}).get("user") or {}
            users = [(node["user"] or {}).get("databaseId") for node in row["authors"]["nodes"]]
            result.append({"commit_sha": row["oid"], "parents": [p["oid"] for p in row["parents"]["nodes"]],
                           "tree_sha": row["tree"]["oid"], "message": row["message"].removesuffix("\n"),
                           "author_id": author.get("databaseId"), "committer_id": committer.get("databaseId"),
                           "authors": users, "signature": "verified" if signed else
                           ("unsigned" if signature is None else "invalid")})
        return result
