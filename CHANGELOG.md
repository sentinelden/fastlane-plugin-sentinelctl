# Changelog

## [Unreleased]

### Added

- `sentinelctl_audit`: audits an `.ipa`, `.app`, `.apk`, `.aab` or Mach-O with
  sentinelctl, writes SARIF, a CycloneDX SBOM, JSON and Markdown reports, and
  fails the lane on findings at a threshold, a policy, a missing protection or
  an undeclared privacy manifest change. Inputs, report names and exit codes
  match the GitHub Action `sentinelden/sentinelctl-action`.
