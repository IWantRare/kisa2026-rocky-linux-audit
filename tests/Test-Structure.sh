#!/usr/bin/env bash
# No root privileges, package installation or OS audit needed.
set -euo pipefail
ROOT=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
shopt -s nullglob
checks=("$ROOT"/checks/U-*.sh)
[[ ${#checks[@]} == 67 ]]
for ((i=1;i<=67;i++)); do
    printf -v id 'U-%02d' "$i"
    printf -v fn 'check_%02d' "$i"
    path="$ROOT/checks/$id.sh"
    [[ -f "$path" ]]
    [[ $(grep -Ec "^$fn\\(\\) \\{" "$path") == 1 ]]
    [[ $(grep -Ec '^check_[0-9]{2}\(\) \{' "$path") == 1 ]]
done
while IFS= read -r -d '' path; do bash -n "$path"; done < <(find "$ROOT" -name '*.sh' -type f -not -path '*/results/*' -print0)
bash "$ROOT/scripts/build-standalone.sh" --check
diff -u <(bash "$ROOT/Run-KisaAudit.sh" --list) <(bash "$ROOT/KISA2026_RockyLinux_Audit.sh" --list)
bash "$ROOT/Run-KisaAudit.sh" --self-test
bash "$ROOT/KISA2026_RockyLinux_Audit.sh" --self-test
# Independently invoking the first and last checks reaches the shared runner.
bash "$ROOT/checks/U-01.sh" --self-test
bash "$ROOT/checks/U-67.sh" --self-test
printf '%s\n' 'PASS: 67 independent check files; syntax, matching lists, self-tests, and standalone consistency.'
printf '%s\n' 'NOTE: actual Rocky Linux VM runtime verification remains separate.'
