#!/usr/bin/env python3
"""Mutation testing for the validation code: does some test notice each check?

For every `require(cond)` in the chosen scopes, rewrite it as
`require(true || (cond))` (the check can no longer fail), run the
validation-focused tests, and record whether they failed ("killed") or not
("survived": no test notices that check is gone). Restores every file
afterwards, whatever happens.

  tools/mutation/disable-checks.py [--limit N] [--match REGEX] [--report out.md] [--strict]

Run it in a scratch worktree: it edits sources while it runs. A mutant that
does not compile is reported as such, not as killed.
"""
import argparse, os, re, signal, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, "mls/src/commonMain/kotlin/com/vitorpamplona/mls")
# (file, function names whose bodies are mutated; None = the whole file)
SCOPES = [
    ("group/GroupValidation.kt", None),
    ("group/MlsGroup.kt", ["applyCommit", "applyProposalList", "validateProposalList", "receiveProposal",
                           "receivePublicProposal", "processPublicCommit", "decryptAndStage", "joinFromWelcome", "externalJoin"]),
    ("group/WireFormatPolicy.kt", None),
]
TESTS = ["com.vitorpamplona.mls.group.*", "com.vitorpamplona.mls.interop.*", "com.vitorpamplona.mls.fuzz.*"]


def function_ranges(text, names):
    """Character ranges of the bodies of the named functions (brace matched)."""
    ranges = []
    for name in names:
        for m in re.finditer(r"fun " + re.escape(name) + r"\(", text):
            brace = text.find("{", m.end())
            # a `= expression` body has no braces before the next fun: skip those
            eq = text.find("=", m.end())
            if brace < 0 or (0 <= eq < brace and text[m.end():eq].count("(") == text[m.end():eq].count(")") and ")" in text[m.end():eq]):
                pass
            depth, i = 0, brace
            while i < len(text):
                if text[i] == "{":
                    depth += 1
                elif text[i] == "}":
                    depth -= 1
                    if depth == 0:
                        ranges.append((brace, i))
                        break
                i += 1
    return ranges


def requires(text, ranges):
    """(start, end, message) of each `require(` condition, matched to its closing
    parenthesis; message is the body of the lambda after it, or "" if none."""
    out = []
    for m in re.finditer(r"\brequire\(", text):
        if ranges is not None and not any(a <= m.start() <= b for a, b in ranges):
            continue
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[i], 0)
            i += 1
        close = i - 1
        end = close
        # ktlint leaves a trailing comma after a multi-line argument
        while text[end - 1] in " \n,":
            end -= 1
        message = ""
        j = close + 1
        while j < len(text) and text[j] in " \n":
            j += 1
        if j < len(text) and text[j] == "{":
            depth, k = 1, j + 1
            while k < len(text) and depth:
                depth += {"{": 1, "}": -1}.get(text[k], 0)
                k += 1
            message = " ".join(text[j + 1:k - 1].split())
        out.append((m.end(), end, message))
    return out


# Checks no test can reach, by their condition (see unreachable()): each sits behind
# an earlier check that refuses the same input first. They stay as defence in
# depth; the report lists them apart from the survivors that need a test.
# A key that is a (condition, message) pair matches only the check whose
# message contains that text, for a condition that other, reachable checks share.
UNREACHABLE = {
    "p.senderType == SenderType.MEMBER && isLiveLeaf(p.senderLeafIndex)":
        "Update and SelfRemove proposals are refused on receipt unless a live member sent them this epoch",
    "proposals.count { (it.proposal as? Proposal.Psk)?.psk.let":
        "only a new group's first commit may carry a reinit/branch PSK, no receiver validates that commit, "
        "and its creator drops a PSK it cannot resolve before building it",
    # Every entry point checks the envelope's group and epoch, and applyCommit
    # checks them again: either copy alone refuses the same input.
    "pubMsg.groupId.contentEquals(groupId)": "applyCommit checks the same again",
    "pubMsg.epoch == epoch": "applyCommit checks the same again",
    "content.groupId.contentEquals(groupId)": "every entry point checks it before applyCommit",
    "content.epoch == epoch": "every entry point checks it before applyCommit",
    "content.contentType == ContentType.COMMIT": "every caller routes by content type before applyCommit",
    # receiveProposal's SelfRemove check has the same condition, and a test kills it.
    ("wireFormat == WireFormat.PUBLIC_MESSAGE$", "An external commit is a PublicMessage"):
        "a PrivateMessage's sender data is a leaf index, so it can only carry a member's commit",
    "proposal is Proposal.Add$":
        "receivePublicProposal refuses a new member's non-Add first, with the same message",
    "keyPackage.version == groupContext.version":
        "MlsKeyPackage.decodeTls refuses any version but 1, and suite 1 is the only group there is",
    "keyPackage.cipherSuite == groupContext.cipherSuite":
        "MlsKeyPackage.decodeTls refuses any ciphersuite but 1, and suite 1 is the only group there is",
    "!update.leafNode.encryptionKey.contentEquals(previous.encryptionKey)":
        "an Update only arrives by reference, and receiveProposal refused one that keeps its leaf's key",
}


def unreachable(cond, message):
    """Keys match the start of a condition; one ending in `$` the whole of it."""
    def matches(key):
        if isinstance(key, tuple):
            key, text = key
            if text not in message:
                return False
        return cond == key[:-1] if key.endswith("$") else cond.startswith(key)
    return next((why for key, why in UNREACHABLE.items() if matches(key)), None)


def run_tests():
    # LargeGroupTest proves scale, not validation, and is most of the run time.
    cmd = ["./gradlew", ":mls:jvmTest", "-q", "--offline", "-PmlsKmpSkipSlowTests"] + [a for t in TESTS for a in ("--tests", t)]
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    out = p.stdout + p.stderr
    if p.returncode == 0:
        return "survived"
    if re.search(r"^e: ", out, re.M) or "Compilation error" in out:
        return "does not compile"
    # Only a failing test kills a mutant; anything else (a daemon crash, an
    # offline resolution failure) says nothing about the check.
    if "There were failing tests" in out or re.search(r" FAILED$", out, re.M):
        return "killed"
    return "error"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--report", default=os.path.join(ROOT, "mutation-report.md"))
    ap.add_argument("--match", help="only the checks whose condition matches this regex")
    ap.add_argument("--strict", action="store_true", help="exit 1 if a check survives that is not listed as unreachable")
    args = ap.parse_args()
    # A SIGTERM (a CI timeout, `timeout`) must still run the finally that restores the source.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    mutants = []
    for rel, names in SCOPES:
        path = os.path.join(SRC, rel)
        text = open(path).read()
        ranges = None if names is None else function_ranges(text, names)
        for start, end, message in requires(text, ranges):
            line = text.count("\n", 0, start) + 1
            mutants.append((rel, start, end, line, text[start:end].strip().replace("\n", " ")[:110], message))
    if args.match:
        mutants = [m for m in mutants if re.search(args.match, m[4])]
    if args.limit:
        mutants = mutants[: args.limit]
    print(f"{len(mutants)} mutants", flush=True)

    results = []
    for n, (rel, start, end, line, cond, message) in enumerate(mutants, 1):
        path = os.path.join(SRC, rel)
        original = open(path).read()
        try:
            open(path, "w").write(original[:start] + "true || (" + original[start:end] + ")" + original[end:])
            t = time.time()
            outcome = run_tests()
        finally:
            open(path, "w").write(original)
        results.append((rel, line, cond, outcome, unreachable(cond, message)))
        print(f"[{n}/{len(mutants)}] {outcome:>16}  {rel}:{line}  {cond}  ({time.time() - t:.0f}s)", flush=True)

    killed = sum(r[3] == "killed" for r in results)
    survived = [r for r in results if r[3] == "survived" and not r[4]]
    shadowed = [r for r in results if r[3] == "survived" and r[4]]
    broken = [r for r in results if r[3] == "does not compile"]
    errors = [r for r in results if r[3] == "error"]
    stale = [r for r in results if r[3] == "killed" and r[4]]
    with open(args.report, "w") as f:
        f.write(f"# Disabled-check mutants\n\n{killed} killed, {len(survived)} survived, "
                f"{len(shadowed)} unreachable, {len(broken)} did not compile, {len(errors)} errored, of {len(results)}.\n\n")
        f.write("## Survivors: checks no test notices\n\n")
        for rel, line, cond, *_ in survived:
            f.write(f"- `{rel}:{line}` `require({cond})`\n")
        f.write("\n## Unreachable: refused earlier by another check\n\n")
        for rel, line, cond, _, why in shadowed:
            f.write(f"- `{rel}:{line}` `require({cond})`: {why}\n")
        if stale:
            f.write("\n## Listed as unreachable, but a test kills them: take them off UNREACHABLE\n\n")
            for rel, line, cond, *_ in stale:
                f.write(f"- `{rel}:{line}` `require({cond})`\n")
        if errors:
            f.write("\n## Errored (the build failed without a failing test; rerun these)\n\n")
            for rel, line, cond, *_ in errors:
                f.write(f"- `{rel}:{line}` `require({cond})`\n")
        if broken:
            f.write("\n## Did not compile (the script could not disable these)\n\n")
            for rel, line, cond, *_ in broken:
                f.write(f"- `{rel}:{line}` `require({cond})`\n")
    print(f"report: {args.report}")
    sys.exit(1 if args.strict and (survived or broken or errors or stale) else 0)


if __name__ == "__main__":
    main()
