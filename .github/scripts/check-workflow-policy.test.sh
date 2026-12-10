#!/usr/bin/env bash
# Tests check-workflow-policy.sh in one run:
#   - a pass cell on this repository's tracked workflows;
#   - one red cell for each condition (a), (b) and (c), each on copies of
#     those workflows planted with one violation in a temporary directory;
#   - form cells on small workflows, for the value forms the check reads.
# A red cell asserts exit 1, exactly one finding, and the named file and line.
# Exit status: 0 when every cell holds, 1 otherwise.
set -euo pipefail
export LC_ALL=C

here="$(cd "$(dirname "$0")" && pwd)"
check="$here/check-workflow-policy.sh"
root="$(git -C "$here" rev-parse --show-toplevel)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Pin-shaped values for the form cells: 40 and 64 lowercase hex characters.
hex=0123456789abcdef
sha="$hex$hex${hex:0:8}"
digest="$hex$hex$hex$hex"

cells=0
failed=0
out=""
rc=0

# run_check <dir>: runs the check on <dir>; sets out and rc.
run_check() {
  if out="$(bash "$check" "$1" 2>&1)"; then
    rc=0
  else
    rc=$?
  fi
}

# findings: the number of "<file>:<line>: " lines in out.
findings() {
  printf '%s\n' "$out" | awk '/^[^ ]+:[0-9]+: / { n++ } END { print n + 0 }'
}

# named <prefix>: out has a line that starts with <prefix>.
named() {
  printf '%s\n' "$out" | PREFIX="$1" awk 'index($0, ENVIRON["PREFIX"]) == 1 { found = 1 } END { exit !found }'
}

ok() {
  cells=$((cells + 1))
  printf 'ok   %s\n' "$1"
}

fail() {
  cells=$((cells + 1))
  failed=$((failed + 1))
  printf 'FAIL %s: %s\n' "$1" "$2"
  if [ -n "$out" ]; then
    printf '%s\n' "$out" | sed 's/^/     | /'
  fi
}

# expect_pass <cell> <dir>: exit 0 and no finding.
expect_pass() {
  run_check "$2"
  if [ "$rc" -eq 0 ] && [ "$(findings)" -eq 0 ]; then
    ok "$1: exit 0, no finding"
  else
    fail "$1" "expected exit 0 and no finding, got exit $rc"
  fi
}

# expect_red <cell> <dir> <prefix>: exit 1 and exactly one finding, which
# starts with <prefix> ("<file>:<line>: <reason>").
expect_red() {
  local n
  run_check "$2"
  n="$(findings)"
  if [ "$rc" -ne 1 ]; then
    fail "$1" "expected exit 1, got exit $rc"
  elif [ "$n" -ne 1 ]; then
    fail "$1" "expected exactly one finding, got $n"
  elif ! named "$3"; then
    fail "$1" "expected a finding starting: $3"
  else
    ok "$1: exit 1, $(printf '%s\n' "$out" | awk '/^[^ ]+:[0-9]+: / { print }')"
  fi
}

# repo <name>: a new git repository under the temporary directory; prints
# its path.
repo() {
  local dir="$tmp/$1"
  mkdir -p "$dir/.github/workflows"
  git -c init.defaultBranch=main -C "$dir" init -q
  printf '%s\n' "$dir"
}

# plant <name>: a new repository holding copies of this repository's tracked
# workflows; prints its path.
plant() {
  local dir f
  dir="$(repo "$1")"
  while IFS= read -r f; do
    mkdir -p "$dir/$(dirname "$f")"
    cp "$root/$f" "$dir/$f"
  done <<EOF
$(git -C "$root" -c core.quotePath=false ls-files -- '.github/workflows/*.yml' '.github/workflows/*.yaml')
EOF
  printf '%s\n' "$dir"
}

# track <dir>: adds the workflows of <dir> to its index, which the check reads.
track() {
  git -C "$1" add -- .github
}

# steps <line>...: a workflow with top-level permissions whose one job has the
# given step lines; the first step line is line 9.
steps() {
  printf '%s\n' 'name: Form' 'on: workflow_dispatch' 'permissions:' '  contents: read' \
    'jobs:' '  form:' '    runs-on: ubuntu-latest' '    steps:'
  printf '%s\n' "$@"
}

# database <line>...: an update-database.yml whose on: is the given lines,
# from line 2.
database() {
  printf '%s\n' 'name: Update Database'
  printf '%s\n' "$@"
  printf '%s\n' 'permissions:' '  contents: read' 'jobs:' '  update:' \
    '    runs-on: ubuntu-latest' '    steps:' '      - run: echo ok'
}

# Pass cell: this repository's tracked workflows.
expect_pass "pass, tracked workflows of this repository" "$root"

# Red cell (a): ci.yml with its first uses: line planted with a tag ref.
d="$(plant red-a)"
f="$d/.github/workflows/ci.yml"
n="$(awk '/^[ \t]*(-[ \t]+)?uses:[ \t]/ { print NR; exit }' "$f")"
awk -v n="$n" 'NR == n { sub(/uses:.*/, "uses: actions/checkout@v4") } { print }' "$f" > "$f.new"
mv "$f.new" "$f"
track "$d"
expect_red "red (a) uses not pinned" "$d" \
  ".github/workflows/ci.yml:$n: uses: actions/checkout@v4 is not pinned"

# Red cell (b): ci.yml with its top-level permissions: block removed.
d="$(plant red-b)"
f="$d/.github/workflows/ci.yml"
awk 'cut && /^[^ \t#]/ { cut = 0 } /^permissions:/ { cut = 1 } !cut { print }' "$f" > "$f.new"
mv "$f.new" "$f"
track "$d"
expect_red "red (b) no top-level permissions key" "$d" \
  ".github/workflows/ci.yml:1: no top-level permissions: key"

# Red cell (c): update-database.yml with a push trigger planted under on:.
d="$(plant red-c)"
f="$d/.github/workflows/update-database.yml"
n="$(awk '/^on:/ { print NR; exit }' "$f")"
awk -v n="$n" '{ print } NR == n { print "  push:"; print "    branches: [main]" }' "$f" > "$f.new"
mv "$f.new" "$f"
track "$d"
expect_red "red (c) push under on" "$d" \
  ".github/workflows/update-database.yml:$((n + 1)): push trigger under on:"

# Form cell: admitted values, a commented-out step, uses: as text in a run:
# line, push in another workflow, and an input named push.
d="$(repo form-admitted)"
steps \
  '      - uses: ./.github/actions/local' \
  "      - uses: \"actions/checkout@$sha\"" \
  "      - uses: 'actions/setup-go@$sha' # v5.6.0" \
  "      - uses: docker://alpine@sha256:$digest" \
  '      # - uses: actions/checkout@v4' \
  '      - run: echo "uses: is text here"' \
  > "$d/.github/workflows/form.yml"
printf '%s\n' 'name: Other' 'on: push' 'permissions: {}' 'jobs:' '  other:' \
  '    runs-on: ubuntu-latest' '    steps:' '      - run: echo ok' \
  > "$d/.github/workflows/other.yml"
database 'on:' '  workflow_dispatch:' '    inputs:' '      push:' '        type: boolean' \
  > "$d/.github/workflows/update-database.yml"
track "$d"
expect_pass "form, admitted values" "$d"

# Form cells for (a).
d="$(repo form-quoted)"
steps '      - uses: "actions/checkout@v4"' > "$d/.github/workflows/form.yml"
track "$d"
expect_red "form (a) quoted tag ref" "$d" \
  ".github/workflows/form.yml:9: uses: actions/checkout@v4 is not pinned"

d="$(repo form-short-sha)"
steps "      - uses: actions/checkout@${sha:0:7}" > "$d/.github/workflows/form.yml"
track "$d"
expect_red "form (a) short sha" "$d" \
  ".github/workflows/form.yml:9: uses: actions/checkout@${sha:0:7} is not pinned"

d="$(repo form-docker-tag)"
steps '      - uses: docker://alpine:3.20' > "$d/.github/workflows/form.yml"
track "$d"
expect_red "form (a) docker image by tag" "$d" \
  ".github/workflows/form.yml:9: uses: docker://alpine:3.20 is not pinned"

d="$(repo form-reusable)"
printf '%s\n' 'name: Form' 'on: workflow_dispatch' 'permissions:' '  contents: read' 'jobs:' \
  '  call:' '    uses: octo-org/example/.github/workflows/build.yml@main' \
  > "$d/.github/workflows/form.yml"
track "$d"
expect_red "form (a) reusable workflow by branch" "$d" \
  ".github/workflows/form.yml:7: uses: octo-org/example/.github/workflows/build.yml@main is not pinned"

d="$(repo form-flow)"
steps "      - { uses: actions/checkout@$sha }" > "$d/.github/workflows/form.yml"
track "$d"
expect_red "form (a) uses in a flow mapping" "$d" \
  ".github/workflows/form.yml:9: uses: inside a flow mapping"

d="$(repo form-next-line)"
steps '      - uses:' '          actions/checkout@v4' > "$d/.github/workflows/form.yml"
track "$d"
expect_red "form (a) value on the next line" "$d" \
  ".github/workflows/form.yml:9: uses: has no value on its line"

d="$(repo form-yaml)"
steps '      - uses: actions/checkout@v4' > "$d/.github/workflows/form.yaml"
track "$d"
expect_red "form (a) a .yaml workflow is read" "$d" \
  ".github/workflows/form.yaml:9: uses: actions/checkout@v4 is not pinned"

# Form cell for (b).
d="$(repo form-job-permissions)"
printf '%s\n' 'name: Form' 'on: workflow_dispatch' 'jobs:' '  form:' '    runs-on: ubuntu-latest' \
  '    permissions:' '      contents: read' '    steps:' '      - run: echo ok' \
  > "$d/.github/workflows/form.yml"
track "$d"
expect_red "form (b) job-level permissions only" "$d" \
  ".github/workflows/form.yml:1: no top-level permissions: key"

# Form cells for (c).
d="$(repo form-on-scalar)"
database 'on: push' > "$d/.github/workflows/update-database.yml"
track "$d"
expect_red "form (c) on push as a scalar" "$d" \
  ".github/workflows/update-database.yml:2: push trigger under on:"

d="$(repo form-on-flow)"
database 'on: [workflow_dispatch, push]' > "$d/.github/workflows/update-database.yml"
track "$d"
expect_red "form (c) on as a flow sequence" "$d" \
  ".github/workflows/update-database.yml:2: push trigger under on:"

d="$(repo form-on-sequence)"
database 'on:' '  - workflow_dispatch' '  - push' > "$d/.github/workflows/update-database.yml"
track "$d"
expect_red "form (c) on as a block sequence" "$d" \
  ".github/workflows/update-database.yml:4: push trigger under on:"

# Form cell: a repository with no tracked workflow cannot be checked.
d="$(repo form-none)"
run_check "$d"
if [ "$rc" -eq 2 ]; then
  ok "form, no tracked workflow: exit 2"
else
  fail "form, no tracked workflow" "expected exit 2, got exit $rc"
fi

printf '%d cells, %d failed\n' "$cells" "$failed"
if [ "$failed" -gt 0 ]; then
  exit 1
fi
