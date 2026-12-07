#!/bin/bash
# End to end: runs the action through the installed fastlane and the installed
# sentinelctl against a real app. Needs macOS with both on PATH.
#   script/e2e.sh [path-to-app]     (default: Calculator.app)
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
target="${1:-/System/Applications/Calculator.app}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/fastlane"
cat > "$work/fastlane/Fastfile" <<FASTFILE
# Loaded the way fastlane loads an installed plugin: by requiring its main file.
\$LOAD_PATH.unshift("$here/lib")
require "fastlane/plugin/sentinelctl"
lane :audit do
  result = sentinelctl_audit(binary: "$target", output_dir: "$work/reports",
                             fail_build: false, require_protections: ["anti-debug"])
  UI.message("E2E exit_code=#{result[:exit_code]} finding_count=#{result[:finding_count]} gates_failed=#{result[:gates_failed].length}")
end
FASTFILE
cd "$work"
LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8 FASTLANE_SKIP_UPDATE_CHECK=1 FASTLANE_HIDE_CHANGELOG=1 \
  FASTLANE_DISABLE_COLORS=1 fastlane audit < /dev/null 2>&1 | grep -E "E2E |fastlane.tools finished|Error" || true
ls "$work/reports"
