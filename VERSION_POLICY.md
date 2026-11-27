# Version provenance policy

`bhqc` had published `1.0.0` in `pyproject.toml` for hundreds of commits with no
tag and no release. That made the string useless as a freshness signal. This
policy restores provenance without a remote release:

1. **The version string is a compatibility label, not a freshness marker.**
   It is defined once, at `pyproject.toml:3`, and is reported by `bhqc -V`.
2. **The authoritative identity of a build is the git commit SHA.** `report.json`
   records the tool version; pair it with `git rev-parse HEAD` of the checkout
   that produced the report. Two commits may legitimately share `1.0.0`.
3. **A local `v<version>` tag marks the commit that implements that version.**
   This repository carries `v1.0.0` locally. No push is required or implied;
   publishing the tag is a separate human decision.
4. **A next release must do both in one boundary:** bump `[project].version`
   and create an annotated `vX.Y.Z` tag on the commit that carries the bump.
   An untagged commit is a development snapshot, not a release.
5. **Verification is a command, not a claim:**
   `./scripts/verify-version.sh` exits 0 only when the declared version has a
   matching tag pointing at `HEAD`. It prints the version, tag and short SHA.

Why a local tag rather than deriving the version at runtime: `importlib.metadata`
reads whatever was installed, which can lag the working tree, and embedding a
SHA into source makes every commit dirty. A tag on the reviewed commit is
unambiguous, cheap, and survives an offline checkout.
