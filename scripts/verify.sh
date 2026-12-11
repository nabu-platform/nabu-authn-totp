#!/bin/sh
set -eu
module=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
core=$module/../nabu-authn
fixture=$(mktemp -d "$module/.verify.XXXXXX")
trap 'rm -rf -- "$fixture"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$fixture/core"
cp -R "$core/src" "$core/scripts" "$core/pom.xml" "$fixture/core/"
export TMPDIR="$fixture"
mvn -f "$fixture/core/pom.xml" -Dmaven.repo.local="$fixture/repository" -Dmaven.test.skip=true install
python3 "$fixture/core/scripts/verify-postgresql.py" -f "$module/pom.xml" -Dmaven.repo.local="$fixture/repository"
