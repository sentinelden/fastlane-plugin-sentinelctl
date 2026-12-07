require "fileutils"
require "fastlane/action"
require_relative "../helper/sentinelctl_helper"

module Fastlane
  module Actions
    module SharedValues
      SENTINELCTL_EXIT_CODE = :SENTINELCTL_EXIT_CODE
      SENTINELCTL_FINDING_COUNT = :SENTINELCTL_FINDING_COUNT
      SENTINELCTL_SARIF_PATH = :SENTINELCTL_SARIF_PATH
      SENTINELCTL_SBOM_PATH = :SENTINELCTL_SBOM_PATH
      SENTINELCTL_JSON_PATH = :SENTINELCTL_JSON_PATH
      SENTINELCTL_MARKDOWN_PATH = :SENTINELCTL_MARKDOWN_PATH
    end

    class SentinelctlAuditAction < Action
      def self.run(params)
        helper = Helper::SentinelctlHelper
        tool = params[:sentinelctl_path]
        binary = File.expand_path(params[:binary].to_s)
        output_dir = File.expand_path(params[:output_dir])
        manifest = params[:privacy_manifest]
        manifest_baseline = params[:privacy_manifest_baseline]

        if helper.present?(manifest) != helper.present?(manifest_baseline)
          UI.user_error!("Set privacy_manifest and privacy_manifest_baseline together, or neither.")
        end

        FileUtils.mkdir_p(output_dir)
        paths = helper.report_paths(output_dir)
        failed = []

        audit = helper.audit_command(
          sentinelctl: tool, binary: binary, output_dir: output_dir,
          severity_threshold: params[:severity_threshold], policy: params[:policy],
          baseline: params[:baseline], baseline_key: params[:baseline_key],
          rule_packs: params[:rule_packs], rule_pack_keys: params[:rule_pack_keys],
          notes: params[:notes]
        )
        audit_exit = execute(helper, audit, "audit")
        if helper.outcome(audit_exit) == :gate_failed
          failed << "findings at #{params[:severity_threshold]} or above, or a failing policy"
        end

        # The gates run even when the audit gate failed, as in the GitHub
        # Action: a failing gate is still a report worth reading.
        required = helper.list(params[:require_protections])
        unless required.empty?
          cmd = helper.protections_command(sentinelctl: tool, binary: binary, required: required)
          if helper.outcome(execute(helper, cmd, "protections", report: paths[:protections])) == :gate_failed
            failed << "a required protection is missing (#{paths[:protections]})"
          end
        end

        if helper.present?(manifest)
          cmd = helper.privacy_diff_command(sentinelctl: tool, baseline: File.expand_path(manifest_baseline),
                                            manifest: File.expand_path(manifest),
                                            declared: params[:privacy_manifest_declared])
          if helper.outcome(execute(helper, cmd, "privacy-diff", report: paths[:privacy_diff])) == :gate_failed
            failed << "an undeclared privacy manifest change (#{paths[:privacy_diff]})"
          end
        end

        count = helper.finding_count(paths[:json])
        Actions.lane_context[SharedValues::SENTINELCTL_EXIT_CODE] = audit_exit
        Actions.lane_context[SharedValues::SENTINELCTL_FINDING_COUNT] = count
        Actions.lane_context[SharedValues::SENTINELCTL_SARIF_PATH] = paths[:sarif]
        Actions.lane_context[SharedValues::SENTINELCTL_SBOM_PATH] = paths[:sbom]
        Actions.lane_context[SharedValues::SENTINELCTL_JSON_PATH] = paths[:json]
        Actions.lane_context[SharedValues::SENTINELCTL_MARKDOWN_PATH] = paths[:markdown]
        UI.message("sentinelctl: #{count.nil? ? 'no' : count} finding(s). Reports are in #{output_dir}")

        unless failed.empty?
          message = "sentinelctl gate failed: #{failed.join('; ')}."
          params[:fail_build] ? UI.user_error!(message) : UI.important(message)
        end

        { exit_code: audit_exit, finding_count: count, gates_failed: failed }.merge(paths)
      end

      # Runs one sentinelctl command and returns its exit status. An exit that
      # is neither a pass nor a failed gate (bad input, a rule pack that fails
      # verification) stops the lane whatever fail_build says.
      def self.execute(helper, cmd, name, report: nil)
        UI.command(cmd.join(" "))
        begin
          output, status = helper.run(cmd)
        rescue Errno::ENOENT
          UI.user_error!("sentinelctl was not found at '#{cmd.first}'. #{helper::INSTALL_HINT}")
        end
        output.each_line { |line| UI.command_output(line.chomp) }
        File.write(report, output) if report
        if helper.outcome(status) == :error
          UI.user_error!("sentinelctl #{name} could not run (exit #{status}). See the output above.")
        end
        status
      end

      def self.description
        "Audit an iOS or Android build with sentinelctl, the free SentinelDen Studio CLI, and fail the lane on findings"
      end

      def self.details
        "Runs the same audit engine as SentinelDen Studio on an .ipa, .app, .apk, .aab or Mach-O, " \
          "writes SARIF, a CycloneDX SBOM, JSON and Markdown reports, and fails the lane when a finding " \
          "reaches your threshold, a policy fails, a required protection is missing or the privacy " \
          "manifest changes without being declared. The audit runs locally: the build is never uploaded."
      end

      def self.authors
        ["Sentinel Den"]
      end

      def self.available_options
        helper = Helper::SentinelctlHelper
        [
          FastlaneCore::ConfigItem.new(key: :binary,
                                       env_name: "SENTINELCTL_BINARY",
                                       description: "Path to the .ipa, .app, .apk, .aab or Mach-O. Defaults to the last build_app (gym) or gradle output",
                                       default_value: Actions.lane_context[:IPA_OUTPUT_PATH] ||
                                                      Actions.lane_context[:GRADLE_AAB_OUTPUT_PATH] ||
                                                      Actions.lane_context[:GRADLE_APK_OUTPUT_PATH],
                                       default_value_dynamic: true,
                                       verify_block: proc do |value|
                                         UI.user_error!("No build to audit at '#{value}'") unless File.exist?(File.expand_path(value.to_s))
                                       end),
          FastlaneCore::ConfigItem.new(key: :severity_threshold,
                                       env_name: "SENTINELCTL_SEVERITY_THRESHOLD",
                                       description: "Fail at this severity or above: #{helper::SEVERITIES.join(', ')}",
                                       default_value: "high",
                                       verify_block: proc do |value|
                                         UI.user_error!("severity_threshold must be one of #{helper::SEVERITIES.join(', ')}") unless helper::SEVERITIES.include?(value)
                                       end),
          FastlaneCore::ConfigItem.new(key: :output_dir,
                                       env_name: "SENTINELCTL_OUTPUT_DIR",
                                       description: "Where the reports are written",
                                       default_value: "sentinel-reports"),
          FastlaneCore::ConfigItem.new(key: :policy,
                                       env_name: "SENTINELCTL_POLICY",
                                       description: "Policy gate: standard, strict, or a path to a policy JSON file",
                                       optional: true,
                                       verify_block: proc do |value|
                                         unless helper::POLICY_PRESETS.include?(value) || File.file?(File.expand_path(value))
                                           UI.user_error!("policy must be standard, strict or an existing JSON file")
                                         end
                                       end),
          FastlaneCore::ConfigItem.new(key: :baseline,
                                       env_name: "SENTINELCTL_BASELINE",
                                       description: "Baseline file: the gate then fires only on findings new since it",
                                       optional: true,
                                       verify_block: proc { |value| verify_file(value, "baseline") }),
          FastlaneCore::ConfigItem.new(key: :baseline_key,
                                       env_name: "SENTINELCTL_BASELINE_KEY",
                                       description: "Base64 Ed25519 key the baseline must be signed with",
                                       optional: true,
                                       sensitive: true),
          FastlaneCore::ConfigItem.new(key: :rule_packs,
                                       env_name: "SENTINELCTL_RULE_PACKS",
                                       description: "Rule packs exported from Studio (array, or comma-separated)",
                                       type: Array,
                                       optional: true),
          FastlaneCore::ConfigItem.new(key: :rule_pack_keys,
                                       env_name: "SENTINELCTL_RULE_PACK_KEYS",
                                       description: "Base64 Ed25519 keys a rule pack must be signed with. With a key set, any other pack is refused",
                                       type: Array,
                                       optional: true),
          FastlaneCore::ConfigItem.new(key: :notes,
                                       env_name: "SENTINELCTL_NOTES",
                                       description: "Notes file exported from Studio's Research workbench; each note is reported as a finding",
                                       optional: true,
                                       verify_block: proc { |value| verify_file(value, "notes") }),
          FastlaneCore::ConfigItem.new(key: :require_protections,
                                       env_name: "SENTINELCTL_REQUIRE_PROTECTIONS",
                                       description: "Protections the build must have: #{helper::PROTECTIONS.join(', ')}",
                                       type: Array,
                                       optional: true,
                                       verify_block: proc do |value|
                                         unknown = helper.list(value) - helper::PROTECTIONS
                                         UI.user_error!("Unknown protection(s): #{unknown.join(', ')}") unless unknown.empty?
                                       end),
          FastlaneCore::ConfigItem.new(key: :privacy_manifest,
                                       env_name: "SENTINELCTL_PRIVACY_MANIFEST",
                                       description: "This build's PrivacyInfo.xcprivacy. Set with privacy_manifest_baseline",
                                       optional: true,
                                       verify_block: proc { |value| verify_file(value, "privacy_manifest") }),
          FastlaneCore::ConfigItem.new(key: :privacy_manifest_baseline,
                                       env_name: "SENTINELCTL_PRIVACY_MANIFEST_BASELINE",
                                       description: "The PrivacyInfo.xcprivacy to compare with, usually the last release's",
                                       optional: true,
                                       verify_block: proc { |value| verify_file(value, "privacy_manifest_baseline") }),
          FastlaneCore::ConfigItem.new(key: :privacy_manifest_declared,
                                       env_name: "SENTINELCTL_PRIVACY_MANIFEST_DECLARED",
                                       description: "Text file naming each expected manifest change. Any change it does not name fails the gate",
                                       optional: true,
                                       verify_block: proc { |value| verify_file(value, "privacy_manifest_declared") }),
          FastlaneCore::ConfigItem.new(key: :fail_build,
                                       env_name: "SENTINELCTL_FAIL_BUILD",
                                       description: "Fail the lane when a gate fails. Set false to report only",
                                       type: Boolean,
                                       default_value: true),
          FastlaneCore::ConfigItem.new(key: :sentinelctl_path,
                                       env_name: "SENTINELCTL_PATH",
                                       description: "The sentinelctl executable",
                                       default_value: "sentinelctl")
        ]
      end

      def self.verify_file(value, name)
        UI.user_error!("#{name}: no file at '#{value}'") unless File.file?(File.expand_path(value.to_s))
      end

      def self.output
        [
          ["SENTINELCTL_EXIT_CODE", "The audit's exit code: 0 clean, 2 a gate failed"],
          ["SENTINELCTL_FINDING_COUNT", "How many findings the audit reported"],
          ["SENTINELCTL_SARIF_PATH", "The SARIF 2.1 report, for code scanning"],
          ["SENTINELCTL_SBOM_PATH", "The CycloneDX 1.6 SBOM"],
          ["SENTINELCTL_JSON_PATH", "The full JSON report"],
          ["SENTINELCTL_MARKDOWN_PATH", "The Markdown report"]
        ]
      end

      def self.return_value
        "A hash with :exit_code, :finding_count, :gates_failed and the path of each report"
      end

      def self.example_code
        [
          'sentinelctl_audit(binary: "build/MyApp.ipa")',
          'build_app(scheme: "MyApp")
          sentinelctl_audit(severity_threshold: "high", policy: "strict")',
          'gradle(task: "bundle", build_type: "Release")
          sentinelctl_audit(require_protections: ["anti-debug", "runtime-guard"])',
          'sentinelctl_audit(
            binary: "build/MyApp.ipa",
            privacy_manifest: "MyApp/PrivacyInfo.xcprivacy",
            privacy_manifest_baseline: "security/PrivacyInfo.last-release.xcprivacy",
            privacy_manifest_declared: "security/privacy-changes.txt"
          )'
        ]
      end

      def self.category
        :testing
      end

      def self.is_supported?(platform)
        [:ios, :android, :mac].include?(platform)
      end
    end
  end
end
