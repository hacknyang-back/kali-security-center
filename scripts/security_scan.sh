#!/usr/bin/env bash
# Re-run the automated Security Assurance checks (SAST, SCA, secrets, malware, integrity, tests) on this checkout.
# Evidence goes OUTSIDE the repo; only the summary is copied by hand into ksc/content/trust.json + docs.
# Tools are not dependencies of KSC: point TOOLS at a folder with venv/bin/{bandit,pip-audit}, gitleaks, root/usr/bin/clamscan, clamdb/.
# DAST (ZAP), strace and tshark runs need a scratch instance and are documented in docs/SECURITY_ASSURANCE_REPORT.md.
set -u
cd "$(dirname "$0")/.."
TOOLS=${TOOLS:-$HOME/ksc-security-evidence/tools}
OUT=${OUT:-$HOME/ksc-security-evidence/$(date +%F)/final}
mkdir -p "$OUT"
log() { printf '%s\t%s\texit=%s\n' "$(date -Is)" "$1" "$2" | tee -a "$OUT/runs.tsv"; }

git rev-parse HEAD > "$OUT/commit.txt"; git status --short > "$OUT/worktree.txt"
.venv/bin/python -c "from ksc import trust; print(trust.fingerprint())" > "$OUT/fingerprint.txt"

"$TOOLS/venv/bin/bandit" --version | head -1 > "$OUT/bandit.version"
"$TOOLS/venv/bin/bandit" -r ksc scripts -f json -o "$OUT/bandit.json" -q; log bandit $?
"$TOOLS/venv/bin/pip-audit" --version > "$OUT/pip-audit.version"
"$TOOLS/venv/bin/pip-audit" -r requirements.txt -f json -o "$OUT/pip-audit-req.json" 2> "$OUT/pip-audit-req.err"; log pip-audit-req $?
"$TOOLS/venv/bin/pip-audit" --path .venv/lib/python3*/site-packages -f json -o "$OUT/pip-audit-venv.json" 2> "$OUT/pip-audit-venv.err"; log pip-audit-venv $?
"$TOOLS/gitleaks" version > "$OUT/gitleaks.version"
"$TOOLS/gitleaks" git . -f json -r "$OUT/gitleaks-git.json" --no-banner 2> "$OUT/gitleaks-git.log"; log gitleaks-git $?
"$TOOLS/gitleaks" dir . -f json -r "$OUT/gitleaks-dir.json" --no-banner 2> "$OUT/gitleaks-dir.log"; log gitleaks-dir $?
R=$TOOLS/root
git archive --format=tar "$(git write-tree)" > "$OUT/release.tar"  # the index: same as HEAD once committed
LD_LIBRARY_PATH=$R/usr/lib/x86_64-linux-gnu "$R/usr/bin/clamscan" --version > "$OUT/clamscan.version"
LD_LIBRARY_PATH=$R/usr/lib/x86_64-linux-gnu "$R/usr/bin/clamscan" -d "$TOOLS/clamdb" -r --scan-archive=yes "$OUT/release.tar" --exclude-dir='^.*/(\.git|\.venv|__pycache__)$' . > "$OUT/clamscan.log" 2>&1; log clamscan $?
sha256sum -c SHA256SUMS > "$OUT/sha256-check.log" 2>&1; log sha256sum $?
.venv/bin/python -m pytest -q -p no:cacheprovider > "$OUT/pytest.log" 2>&1; log pytest $?
echo "evidence: $OUT"
