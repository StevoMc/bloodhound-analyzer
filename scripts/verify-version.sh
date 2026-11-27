#!/usr/bin/env bash
# Verify that the declared version has a local tag on the checked-out commit.
set -euo pipefail

cd "$(dirname "$0")/.."

version="$(python3 -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb"))["project"]["version"])')"
tag="v${version}"

if ! git rev-parse --verify --quiet "refs/tags/${tag}" >/dev/null; then
    echo "VERSION_FAIL: no local tag ${tag} for declared version ${version}" >&2
    exit 1
fi

tagged="$(git tag --points-at HEAD | grep -Fxc "${tag}" || true)"
if [ "${tagged}" != "1" ]; then
    echo "VERSION_FAIL: tag ${tag} does not point at HEAD ($(git rev-parse --short HEAD))" >&2
    exit 1
fi

echo "VERSION_OK version=${version} tag=${tag} head=$(git rev-parse --short HEAD)"
