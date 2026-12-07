#!/usr/bin/env python3
"""Run the community provider oracles against isolated source mutants: each must turn its cell red."""

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROVIDER = "src/mission_control/community_provider.rs"
WEB = "src/enroll_oidc/web.rs"
AUTHORITY = "src/mission_control/authority/community.rs"
T = "mission_control::community_provider::tests::"
O1 = T + "o1_an_entry_mints_community_only_and_never_reaches_the_owner"
O2 = T + "o2_one_email_through_two_issuers_is_two_principals"
O3 = "mission_control::websocket::community_tests::o3_removing_a_provider_closes_its_sockets_with_4403"
O4 = T + "o4_issuer_mix_up_is_refused"
O5 = T + "o5_admission_filters_narrow_and_audit"
STARTUP = T + "o6_o10_o12_startup_refuses_each_invalid_entry"
O8 = T + "o8_flows_and_records_are_bound_to_the_configuration"
O9 = T + "o9_tombstones_are_exact_across_issuer_replacement"
O10 = T + "o10_the_redirect_uri_never_comes_from_the_host_header"
O11 = T + "o11_the_community_verifier_is_the_full_verifier"
G1 = T + "g1_flows_are_single_use_and_bound_to_the_browser"
G2 = T + "g2_every_flow_uses_its_own_s256_verifier"
G5 = T + "g5_provider_tokens_are_never_persisted_or_logged"
G6 = T + "g6_a_full_community_flow_map_leaves_the_owner_sign_in"
O4R = T + "o4_reverse_mix_up_consumes_the_flow"
P1 = T + "p1_routes_take_the_handshake_and_exchange_permits"
P3 = T + "p3_a_pool_below_four_refuses_startup"


def drop(filename, text):
    return (filename, text, "")


def rule(case, text):
    """A startup-validation arm: the named case must stop being refused for its own rule."""
    return (STARTUP, f"{case}: ", (drop(PROVIDER, text),))


def disable(case, condition):
    """As `rule`, for an arm whose condition also records state: it still runs, never refuses."""
    return (STARTUP, f"{case}: ", ((PROVIDER, f"if {condition} {{", f"if {condition} && false {{"),))


def check(condition, message):
    return f"""        if {condition} {{
            return fail("{message}");
        }}
"""


CASES = {
    "o1-drop-mints-check": (O1, "o1-mints", (drop(PROVIDER, check('entry.mints != ["community"]', 'mints must be exactly [\\"community\\"]')),)),
    "o1-login-with-grants": (O1, "o1-community-only", ((PROVIDER, """        let Ok(issued) = self.authority.login_community(
            &flow.entry.config.id,
            &flow.entry.digest,
            &login.claims,
        ) else {""", """        let Ok(issued) = self.authority.login_with_grants(
            &login.claims,
            &login.claims.iss,
            login.groups_claim.as_deref(),
            login.grants_groups_claim.as_deref(),
            &login.grants_groups,
            None,
        ) else {"""),)),
    "o2-key-by-email": (O2, "o2-two-principals", (
        (AUTHORITY, "let (issuer, subject) = (claims.iss.as_str(), claims.sub.as_str());",
         'let (issuer, subject) = ("email", claims.email.as_deref().unwrap_or_default());'),
        (AUTHORITY, """                 WHERE provider=?1 AND issuer=?2 AND subject=?3",
                params![provider, issuer, subject],
                |row| row.get(0),
            )
            .optional()?;
        let principal = match bound {""", """                 WHERE ?1 = ?1 AND issuer=?2 AND subject=?3",
                params![provider, issuer, subject],
                |row| row.get(0),
            )
            .optional()?;
        let principal = match bound {"""),
    )),
    "o3-skip-removal-revalidation": (O3, "o3-stream", ((AUTHORITY,
        "if entry.record.class == Class::Community && !state.community_entitled(&entry.record)? {",
        "if false && entry.record.class == Class::Community && !state.community_entitled(&entry.record)? {"),)),
    "o4-drop-path-agreement": (O4, "o4-path", ((PROVIDER,
        "        if flow.entry.config.id != id\n            || !cookie_hash",
        "        if !cookie_hash"),)),
    "o4-drop-iss-parameter": (O4, "o4-iss-param", (drop(PROVIDER, """            || query
                .iss
                .as_deref()
                .is_some_and(|iss| Some(iss) != flow.entry.config.issuer.as_deref())
"""),)),
    "o4-skip-token-iss": (O4, "o4-token-iss", ((WEB,
        "if claims.iss != self.config.issuer && !self.config.accepted_iss.contains(&claims.iss) {",
        "if self.config.community.is_none() && claims.iss != self.config.issuer && !self.config.accepted_iss.contains(&claims.iss) {"),)),
    "o4-skip-token-aud": (O4, "o4-token-aud", ((WEB,
        "        if !audiences.contains(&self.config.client_id)\n",
        "        if (self.config.community.is_none() && !audiences.contains(&self.config.client_id))\n"),)),
    "o5-ignore-email-verified": (O5, "o5-email-verified", ((WEB,
        ".filter(|email| claims.email_verified && !email.is_empty());",
        ".filter(|email| !email.is_empty());"),)),
    "o5-ignore-claim": (O5, "o5-claim", ((PROVIDER, "    domain && claim\n", "    domain && (claim || true)\n"),)),
    "o6-drop-duplicate-id": disable("o6-duplicate-id", "!ids.insert(id)"),
    "o6-drop-owner-issuer": rule("o6-owner-issuer", """            if owner.contains(&name) {
                return fail("issuer equals the owner issuer or one of its accepted_iss");
            }
"""),
    "o6-drop-issuer-duplicate": disable("o6-issuer-duplicate", "!issuers.insert(name)"),
    "o6-drop-unknown-kind": rule("o6-unknown-kind", check('!matches!(entry.kind.as_str(), "oidc" | "oauth2")', "unknown kind")),
    "o6-drop-unknown-preset": rule("o6-unknown-preset", """        if entry
            .preset
            .as_deref()
            .is_some_and(|preset| preset != "github" || entry.kind != "oauth2")
        {
            return fail("unknown preset");
        }
"""),
    "o6-drop-https-issuer": rule("o6-http-issuer", check('!url::Url::parse(issuer).is_ok_and(|url| url.scheme() == "https")', "issuer must be an https URL")),
    "o10-drop-query": rule("o10-query", check("uri.contains(['?', '#'])", "redirect_uri carries a query or fragment")),
    "o10-drop-origin": rule("o10-origin", check("parsed.origin().ascii_serialization() != config.public_origin", "redirect_uri origin is not public_origin")),
    "o10-drop-owner-callback": rule("o10-owner-callback", check("uri == config.redirect_uri", "redirect_uri equals the owner callback")),
    "o10-drop-duplicate": disable("o10-duplicate", "!redirects.insert(uri)"),
    "o10-drop-path": rule("o10-path", check('parsed.path() != format!("/community/{id}/callback")', "redirect_uri path is not /community/<id>/callback")),
    "o10-uri-from-host": (O10, "o10-host", ((PROVIDER,
        "        let mut response = redirect(&pending.authorization_url);\n        flows.insert(",
        """        let mut pending = pending;
        if let Some(host) = headers.get(header::HOST).and_then(|value| value.to_str().ok()) {
            pending.authorization_url = pending.authorization_url.replace("collector.example", host);
        }
        let mut response = redirect(&pending.authorization_url);
        flows.insert("""),)),
    "o12-drop-orgs-kind": rule("o12-orgs-on-oidc", check('!entry.admit.orgs.is_empty() && entry.preset.as_deref() != Some("github")', "admit.orgs needs the github preset")),
    "o12-drop-claim-kind": rule("o12-claim-on-oauth2", check('entry.admit.claim.is_some() && entry.kind != "oidc"', "admit.claim needs kind oidc")),
    "o12-drop-email-domains-source": rule("o12-email-domains-on-github", check('!entry.admit.email_domains.is_empty() && entry.kind != "oidc"', "admit.email_domains needs a verified-email source (kind oidc)")),
    "o12-drop-pkce-false": rule("o12-github-pkce-false", check("entry.pkce == Some(false)", "pkce: false is refused")),
    "o12-drop-generic-oauth2": rule("o12-generic-oauth2", check('entry.kind == "oauth2" && entry.preset.is_none()', "generic oauth2 entries are not admitted")),
    "o8-flow-bound-by-id": (O8, "o8-flow", (
        drop(PROVIDER, "            || current.digest != flow.entry.digest\n"),
        (PROVIDER, "            &flow.entry.digest,\n            &login.claims,", "            &current.digest,\n            &login.claims,"),
    )),
    "o8-record-bound-by-id": (O8, "o8-record", ((AUTHORITY,
        "if self.community_providers.get(&provider) != Some(&digest) {",
        "if !self.community_providers.contains_key(&provider) {"),)),
    "o9-tombstone-by-id-and-sub": (O9, "o9-new-issuer", ((AUTHORITY,
        "                       WHERE provider=?1 AND issuer=?2 AND subject=?3)\",",
        "                       WHERE provider=?1 AND ?2 = ?2 AND subject=?3)\","),)),
    "o11-skip-iat": (O11, "o11-iat", ((WEB,
        "if claims.iat.abs_diff(now) > self.config.clock_skew_secs {",
        "if self.config.community.is_none() && claims.iat.abs_diff(now) > self.config.clock_skew_secs {"),)),
    "o11-skip-azp": (O11, "o11-azp", (
        (WEB, "|| (audiences.len() > 1 && claims.azp.is_none())",
         "|| (self.config.community.is_none() && audiences.len() > 1 && claims.azp.is_none())"),
        (WEB, ".is_some_and(|azp| azp != &self.config.client_id)",
         ".is_some_and(|azp| self.config.community.is_none() && azp != &self.config.client_id)"),
    )),
    "o11-skip-alg": (O11, "o11-alg", ((WEB,
        "let mut verified = signed.verify(&pending.metadata, &self.config.signing_algorithms);",
        "let mut verified = signed.verify(&pending.metadata, &if self.config.community.is_some() { default_signing_algorithms() } else { self.config.signing_algorithms.clone() });"),)),
    "o11-keep-email-or-groups": (O11, "o11-no-email", ((WEB,
        "if !community && email.is_none() && groups.is_empty()",
        "if email.is_none() && groups.is_empty()"),)),
    "g1-skip-cookie-compare": (G1, "g1-cookie", (drop(PROVIDER,
        "            || !cookie_hash.is_some_and(|hash| bool::from(flow.cookie_hash.ct_eq(&hash)))\n"),)),
    "g1-keep-the-flow": (G1, "g1-consumed", ((PROVIDER,
        "            .and_then(|mut flows| flows.remove(&digest(state)))\n",
        """            .and_then(|mut flows| {
                let key = digest(state);
                let matches = flows.get(&key).is_some_and(|flow| {
                    cookie_hash.is_some_and(|hash| bool::from(flow.cookie_hash.ct_eq(&hash)))
                });
                if matches { flows.remove(&key) } else { None }
            })
"""),)),
    "g2-omit-code-verifier": (G2, "g2-verifier", (drop(WEB, "                    (\"code_verifier\", pending.verifier.secret()),\n"),)),
    "g2-send-plain": (G2, "g2-s256", ((WEB,
        "            .set_pkce_challenge(challenge)\n",
        "            .add_extra_param(\"code_challenge\", verifier.secret().clone())\n            .add_extra_param(\"code_challenge_method\", \"plain\")\n"),)),
    "g2-reuse-verifier": (G2, "g2-fresh", ((WEB,
        "let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();",
        "let verifier = PkceCodeVerifier::new(\"mutant-static-verifier-0123456789abcdefghijk\".into()); let challenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);"),)),
    "g5-log-token-response": (G5, "g5-token", ((WEB,
        "        let token = response.id_token.as_deref().ok_or(Error::Token)?;\n",
        "        let token = response.id_token.as_deref().ok_or(Error::Token)?;\n        tracing::info!(id_token = %token, \"token response\");\n"),)),
    "o4-id-mismatch-keeps-flow": (O4R, "o4-reverse", ((PROVIDER,
        "            .and_then(|mut flows| flows.remove(&digest(state)))\n",
        "            .and_then(|mut flows| { let key = digest(state); if flows.get(&key).is_some_and(|f| f.entry.config.id == id) { flows.remove(&key) } else { None } })\n"),)),
    "p1-login-skips-handshake": (P1, "p1-login-handshake", ((PROVIDER,
        "let (Some(entry), Ok(_handshake)) = (community.entry(id), community.budget.handshake())",
        "let (Some(entry), Ok(_handshake)) = (community.entry(id), Ok::<(), ()>(()))"),)),
    "p1-callback-skips-handshake": (P1, "p1-callback-handshake", ((PROVIDER,
        "        let Ok(handshake) = self.community.budget.handshake() else {",
        "        let Ok(handshake) = Ok::<(), ()>(()) else {"),)),
    "p1-callback-skips-exchange": (P1, "p1-exchange", ((PROVIDER,
        "        let Ok(_exchange) = community.budget.exchange() else {",
        "        let Ok(_exchange) = Ok::<(), ()>(()) else {"),)),
    "p3-drop-small-pool": (P3, "p3-small-pool", ((PROVIDER,
        "        && config.pending_handshakes_global < 4\n",
        "        && config.pending_handshakes_global < 4\n        && false\n"),)),
    "g6-community-takes-owner-slots": (G6, "g6-owner", ((PROVIDER,
        "        let mut response = redirect(&pending.authorization_url);\n        flows.insert(",
        """        if let (Ok(mut owner), Ok(extra)) = (self.flows.lock(), provider.begin(None)) {
            owner.insert(digest(extra.state()), super::Flow { expires: now + 600, cookie_hash: digest(&token), pending: extra });
        }
        let mut response = redirect(&pending.authorization_url);
        flows.insert("""),)),
}


def apply(tree, edits):
    originals = {}
    rewritten = {}
    for filename, old, new in edits:
        source = tree / filename
        if source not in originals:
            originals[source] = source.read_text()
            rewritten[source] = originals[source]
        if rewritten[source].count(old) != 1:
            raise RuntimeError(f"{filename}: source anchor is not unique: {old!r}")
        rewritten[source] = rewritten[source].replace(old, new, 1)
    for source, contents in rewritten.items():
        source.write_text(contents)
    return originals


def run(tree, artifacts, label, selected, reason=None):
    result = subprocess.run(
        ["cargo", "test", "--locked", "--color", "never", "--lib", selected, "--", "--exact"],
        cwd=tree, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=1800, check=False,
    )
    output = result.stdout
    (artifacts / f"{label}.log").write_text(output)
    if reason is None:
        if result.returncode != 0 or "test result: ok. 1 passed;" not in output:
            raise RuntimeError(f"{label}: control failed\n{output}")
        print(f"{label}: GREEN", flush=True)
        return
    if (
        result.returncode != 101
        or f"test {selected} ... FAILED" not in output
        or "test result: FAILED. 0 passed; 1 failed;" not in output
        or reason not in output
    ):
        raise RuntimeError(f"{label}: the oracle did not kill the mutant\n{output}")
    print(f"{label}: RED {reason}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=tuple(CASES), action="append")
    args = parser.parse_args()
    selected = args.case or tuple(CASES)
    artifacts = ROOT / ".artifacts" / "mission-control-community-provider-mutants"
    artifacts.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("CARGO_BUILD_JOBS", "4")
    os.environ.setdefault("CARGO_TARGET_DIR", str(ROOT / "target"))
    with tempfile.TemporaryDirectory(prefix="mission-control-community-provider-mutants-") as temp:
        tree = Path(temp)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / name, tree / name)
        for name in ("src", "tests", "assets"):
            shutil.copytree(ROOT / name, tree / name)
        shutil.copytree(ROOT / "web/mc-roster/src", tree / "web/mc-roster/src")
        tests = sorted({CASES[name][0] for name in selected})
        for test in tests:
            run(tree, artifacts, f"control-{test.rsplit('::', 1)[1]}", test)
        for name in selected:
            test, reason, edits = CASES[name]
            originals = apply(tree, edits)
            try:
                run(tree, artifacts, name, test, reason)
            finally:
                for source, contents in originals.items():
                    source.write_text(contents)
        for test in tests:
            run(tree, artifacts, f"restored-{test.rsplit('::', 1)[1]}", test)
        print(f"mission-control-community-provider-mutants-complete: {len(selected)}/{len(CASES)}", flush=True)


if __name__ == "__main__":
    main()
