require "json"
require "open3"

module Fastlane
  module Helper
    # Everything the action does that does not need fastlane: the command
    # lines, what each exit code means and the finding count. Kept apart so it
    # can be tested without loading fastlane.
    class SentinelctlHelper
      SEVERITIES = %w[critical high medium low info].freeze
      POLICY_PRESETS = %w[standard strict].freeze
      PROTECTIONS = %w[jailbreak-detection anti-debug hook-detection tamper-detection
                       certificate-pinning attestation runtime-guard].freeze

      # The same file names as the GitHub Action, so reports look alike
      # whichever way the CLI ran.
      REPORT_FILES = {
        json: "sentinel-report.json",
        sarif: "sentinel-report.sarif",
        sbom: "sentinel-sbom.cyclonedx.json",
        markdown: "sentinel-report.md",
        protections: "sentinel-protections.txt",
        privacy_diff: "sentinel-privacy-diff.txt"
      }.freeze

      INSTALL_HINT = "Install sentinelctl first: `brew install sentinelden/tap/sentinelctl` on macOS, " \
                     "or the Linux build from https://github.com/sentinelden/sentinelctl-action/releases. " \
                     "Or point sentinelctl_path at it.".freeze

      def self.report_paths(output_dir)
        REPORT_FILES.each_with_object({}) { |(key, name), paths| paths[key] = File.join(output_dir, name) }
      end

      # The audit command as an argument list. It never goes through a shell,
      # so a path with spaces or quotes is passed as it is.
      def self.audit_command(sentinelctl:, binary:, output_dir:, severity_threshold: "high",
                             policy: nil, baseline: nil, baseline_key: nil,
                             rule_packs: [], rule_pack_keys: [], notes: nil)
        paths = report_paths(output_dir)
        cmd = [sentinelctl, "audit", binary,
               "--min", severity_threshold,
               "--sarif", paths[:sarif],
               "--sbom", paths[:sbom],
               "--json", paths[:json],
               "--markdown", paths[:markdown]]
        cmd += ["--policy", policy] if present?(policy)
        cmd += ["--baseline", baseline] if present?(baseline)
        cmd += ["--baseline-key", baseline_key] if present?(baseline_key)
        list(rule_packs).each { |pack| cmd += ["--rules", pack] }
        list(rule_pack_keys).each { |key| cmd += ["--rules-key", key] }
        cmd += ["--notes", notes] if present?(notes)
        cmd
      end

      def self.protections_command(sentinelctl:, binary:, required:)
        [sentinelctl, "protections", binary, "--require", list(required).join(",")]
      end

      # sentinelctl privacy-diff takes the older manifest first.
      def self.privacy_diff_command(sentinelctl:, baseline:, manifest:, declared: nil)
        cmd = [sentinelctl, "privacy-diff", baseline, manifest]
        cmd += ["--declared", declared] if present?(declared)
        cmd
      end

      # 0 passes. 2 is a gate that failed: findings at or above the threshold,
      # a policy, a missing protection or an undeclared privacy change.
      # Anything else is an error, such as a missing binary or a rule pack that
      # fails verification.
      def self.outcome(exit_status)
        case exit_status
        when 0 then :passed
        when 2 then :gate_failed
        else :error
        end
      end

      def self.finding_count(json_path)
        return nil unless File.file?(json_path)
        report = JSON.parse(File.read(json_path))
        count = report["findingCount"]
        count.is_a?(Integer) ? count : Array(report["findings"]).length
      rescue JSON::ParserError
        nil
      end

      # Runs a command and returns [combined output, exit status]. A non-zero
      # exit is not an exception here: the caller decides what it means.
      def self.run(cmd)
        output, status = Open3.capture2e(*cmd)
        [output, status.exitstatus]
      end

      # Accepts an array or a comma- or newline-separated string, as the
      # GitHub Action does, and drops blanks.
      def self.list(value)
        items = value.is_a?(Array) ? value : value.to_s.split(/[,\n]/)
        items.map { |item| item.to_s.strip }.reject(&:empty?)
      end

      def self.present?(value)
        !value.nil? && !value.to_s.strip.empty?
      end
    end
  end
end
