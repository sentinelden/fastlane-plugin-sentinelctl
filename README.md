# fastlane-plugin-sentinelctl

> Audit your iOS or Android build inside your fastlane lane with `sentinelctl`,
> the free SentinelDen Studio CLI. The lane fails on findings at your threshold,
> a failing policy, a missing protection or an undeclared privacy manifest
> change. The build is never uploaded.

[![CI](https://github.com/sentinelden/fastlane-plugin-sentinelctl/actions/workflows/ci.yml/badge.svg)](https://github.com/sentinelden/fastlane-plugin-sentinelctl/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Getting started

```bash
fastlane add_plugin sentinelctl
```

The plugin runs `sentinelctl`, so install that too. On macOS:

```bash
brew install sentinelden/tap/sentinelctl
```

On Linux, download `sentinelctl-amd64` or `sentinelctl-arm64` and its `.sha256`
from the [releases of sentinelctl-action](https://github.com/sentinelden/sentinelctl-action/releases),
check it with `sha256sum -c`, and put it on `PATH` or point `sentinelctl_path` at it.

## Usage

After `build_app` (gym), the action audits the `.ipa` it just built:

```ruby
lane :release do
  build_app(scheme: "MyApp")
  sentinelctl_audit
end
```

After `gradle`, it audits the `.aab` or `.apk`:

```ruby
lane :release do
  gradle(task: "bundle", build_type: "Release")
  sentinelctl_audit(severity_threshold: "high", policy: "strict")
end
```

Fail the lane when a protection is missing, or when the privacy manifest
changes and nobody said so:

```ruby
sentinelctl_audit(
  binary: "build/MyApp.ipa",
  require_protections: ["anti-debug", "runtime-guard"],
  privacy_manifest: "MyApp/PrivacyInfo.xcprivacy",
  privacy_manifest_baseline: "security/PrivacyInfo.last-release.xcprivacy",
  privacy_manifest_declared: "security/privacy-changes.txt"
)
```

## Options

| Option | Default | Notes |
|---|---|---|
| `binary` | the last `build_app` or `gradle` output | `.ipa`, `.app`, `.apk`, `.aab` or Mach-O |
| `severity_threshold` | `high` | Fail at this severity or above: `critical`, `high`, `medium`, `low`, `info` |
| `output_dir` | `sentinel-reports` | Where the reports are written |
| `policy` | none | `standard` (no criticals), `strict` (no critical or high, no broken crypto) or a policy JSON file |
| `baseline`, `baseline_key` | none | Gate only on findings new since a baseline, and require the baseline to be signed by this key |
| `rule_packs`, `rule_pack_keys` | none | Rule packs exported from Studio, and the keys they must be signed with. With a key set, any other pack is refused |
| `notes` | none | Notes exported from Studio's Research workbench. Each note becomes a finding that says whether its evidence still holds |
| `require_protections` | none | `jailbreak-detection`, `anti-debug`, `hook-detection`, `tamper-detection`, `certificate-pinning`, `attestation`, `runtime-guard` |
| `privacy_manifest`, `privacy_manifest_baseline` | none | This build's `PrivacyInfo.xcprivacy` and the one to compare it with. Set both or neither |
| `privacy_manifest_declared` | none | Text file naming each expected manifest change. Any change it does not name fails the gate |
| `fail_build` | `true` | Set `false` to report without failing the lane |
| `sentinelctl_path` | `sentinelctl` | The executable to run |

Every option can also be set with an environment variable, such as
`SENTINELCTL_SEVERITY_THRESHOLD`. Run `fastlane action sentinelctl_audit` for the
full list.

## Reports and outputs

The reports have the same names as the GitHub Action's:
`sentinel-report.sarif`, `sentinel-sbom.cyclonedx.json`, `sentinel-report.json`
and `sentinel-report.md`, plus `sentinel-protections.txt` and
`sentinel-privacy-diff.txt` when those gates run.

The action sets `SENTINELCTL_EXIT_CODE`, `SENTINELCTL_FINDING_COUNT`,
`SENTINELCTL_SARIF_PATH`, `SENTINELCTL_SBOM_PATH`, `SENTINELCTL_JSON_PATH` and
`SENTINELCTL_MARKDOWN_PATH` in `lane_context`, and returns a hash with
`:exit_code`, `:finding_count`, `:gates_failed` and the path of each report.

## When the lane fails

- **A gate failed** (exit code 2): findings at or above the threshold, a
  policy, a missing protection or an undeclared privacy change. Every gate runs
  before the lane fails, and the reports are written either way. Set
  `fail_build: false` to report only.
- **sentinelctl could not run** (any other exit code), for example a missing
  binary or a rule pack that fails verification. This fails the lane even with
  `fail_build: false`.

## Privacy

The audit runs on your machine or runner. The build is never uploaded, and the
plugin itself makes no network calls.

## Development

```bash
bundle install
bundle exec rake test     # unit tests, with a stand-in sentinelctl
script/e2e.sh             # macOS: the real fastlane and sentinelctl on a real app
```

## License

The plugin is MIT licensed. `sentinelctl` is free and ships under its own
license.
