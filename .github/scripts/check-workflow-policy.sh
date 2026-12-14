#!/usr/bin/env bash
# Checks the tracked GitHub Actions workflows of a repository and exits
# non-zero, naming the file and the line, when one of these does not hold:
#   (a) Every uses: value is pinned. A value with @ ends in @ and a
#       40-character lowercase commit sha, or is a docker:// image ending in
#       @sha256: and a 64-character digest. A value without @ is a local ./
#       path.
#   (b) The workflow has a top-level permissions: key.
#   (c) .github/workflows/update-database.yml has no push key under on:.
#
# The files read are the ones git tracks:
#   git ls-files '.github/workflows/*.yml' '.github/workflows/*.yaml'
# Every line whose key is uses: is read, including text inside run: blocks.
#
# Usage: check-workflow-policy.sh [repository directory]
# Exit status: 0 when every workflow passes, 1 when there is a finding, and
# 2 when the check cannot run.
set -euo pipefail
export LC_ALL=C

# The awk program reads one workflow. WF_FILE is the path printed in findings
# and WF_DBUPDATE is 1 for update-database.yml. It prints one
# "<file>:<line>: <reason>" line per finding.
policy_awk() {
  cat <<'AWK'
function nocomment(s) {
  s = " " s
  if (match(s, /[ \t]#/)) s = substr(s, 1, RSTART - 1)
  sub(/^[ \t]+/, "", s)
  sub(/[ \t]+$/, "", s)
  return s
}
function value(s,   q, v, i) {
  sub(/^[ \t]+/, "", s)
  q = substr(s, 1, 1)
  if (q == "\"" || q == "'") {
    v = substr(s, 2)
    i = index(v, q)
    return (i > 0) ? substr(v, 1, i - 1) : v
  }
  return nocomment(s)
}
function after_colon(s) {
  sub(/^[^:]*:/, "", s)
  return value(s)
}
function pinned(v,   ref) {
  if (index(v, "@") == 0) return (substr(v, 1, 2) == "./")
  ref = v
  sub(/^.*@/, "", ref)
  if (length(ref) == 40 && ref !~ /[^0-9a-f]/) return 1
  return (substr(v, 1, 9) == "docker://" && substr(ref, 1, 7) == "sha256:" && length(ref) == 71 && substr(ref, 8) !~ /[^0-9a-f]/)
}
function report(n, reason) {
  printf "%s:%d: %s\n", file, n, reason
}
BEGIN {
  file = ENVIRON["WF_FILE"]
  dbupdate = (ENVIRON["WF_DBUPDATE"] == "1")
  perms = 0
  on = 0
  kid = -1
  push_reason = "push trigger under on: (this workflow runs only on schedule or workflow_dispatch)"
}
{
  line = $0
  sub(/\r$/, "", line)
  if (line ~ /^[ \t]*$/ || line ~ /^[ \t]*#/) next
  match(line, /^[ \t]*/)
  ind = RLENGTH
  body = substr(line, ind + 1)
  seq = 0
  while (body == "-" || body ~ /^-[ \t]/) {
    seq = 1
    sub(/^-[ \t]*/, "", body)
  }

  # (c): the direct children of on:, at the indent of its first child line.
  if (on && ind == 0 && !seq) on = 0
  if (on) {
    if (kid < 0) kid = ind
    if (ind == kid && (body ~ /^["']?push["']?[ \t]*:/ || (seq && value(body) == "push"))) report(NR, push_reason)
  }

  # (b) and (c): top-level keys.
  if (ind == 0 && !seq) {
    if (body ~ /^["']?permissions["']?[ \t]*:/) perms = 1
    if (dbupdate && body ~ /^["']?on["']?[ \t]*:/) {
      v = after_colon(body)
      if (v == "") {
        on = 1
        kid = -1
      } else if ((" " v " ") ~ /[^A-Za-z0-9_-]push[^A-Za-z0-9_-]/) {
        report(NR, push_reason)
      }
    }
  }

  # (a): uses: values.
  if (body ~ /^["']?uses["']?[ \t]*:/) {
    v = after_colon(body)
    if (v == "") report(NR, "uses: has no value on its line (write the pinned value on the same line)")
    else if (!pinned(v)) report(NR, "uses: " v " is not pinned (use a full 40-character commit sha, a local ./ path, or a docker:// image @sha256: digest)")
  } else if (nocomment(body) ~ /[[{,][ \t]*["']?uses["']?[ \t]*:/) {
    report(NR, "uses: inside a flow mapping or sequence is not checked (write the step as a block mapping)")
  }
}
END {
  if (!perms) report(1, "no top-level permissions: key (add one, for example permissions: with contents: read)")
}
AWK
}

dir="${1:-.}"
if ! root="$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null)"; then
  echo "check-workflow-policy: not a git repository: $dir" >&2
  exit 2
fi
if ! tracked="$(git -C "$root" -c core.quotePath=false ls-files -- '.github/workflows/*.yml' '.github/workflows/*.yaml')"; then
  echo "check-workflow-policy: git ls-files failed in $root" >&2
  exit 2
fi
if [ -z "$tracked" ]; then
  echo "check-workflow-policy: no tracked workflow file under .github/workflows in $root" >&2
  exit 2
fi

program="$(policy_awk)"
files=0
findings=0
while IFS= read -r f; do
  if [ ! -f "$root/$f" ] || [ ! -r "$root/$f" ]; then
    echo "check-workflow-policy: cannot read tracked workflow $f" >&2
    exit 2
  fi
  db=0
  if [ "$f" = ".github/workflows/update-database.yml" ]; then
    db=1
  fi
  if ! out="$(WF_FILE="$f" WF_DBUPDATE="$db" awk "$program" "$root/$f")"; then
    echo "check-workflow-policy: awk failed on $f" >&2
    exit 2
  fi
  files=$((files + 1))
  if [ -n "$out" ]; then
    printf '%s\n' "$out"
    findings=$((findings + $(printf '%s\n' "$out" | wc -l)))
  fi
done <<EOF
$tracked
EOF

echo "workflow policy: $files workflow files checked, $findings findings"
if [ "$findings" -gt 0 ]; then
  exit 1
fi
