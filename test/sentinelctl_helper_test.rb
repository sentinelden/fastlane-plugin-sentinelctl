require "minitest/autorun"
require "tmpdir"
require "fastlane/plugin/sentinelctl/helper/sentinelctl_helper"

class SentinelctlHelperTest < Minitest::Test
  H = Fastlane::Helper::SentinelctlHelper

  def test_the_default_audit_matches_the_github_action
    cmd = H.audit_command(sentinelctl: "sentinelctl", binary: "/b/My App.ipa", output_dir: "/out")
    assert_equal ["sentinelctl", "audit", "/b/My App.ipa", "--min", "high",
                  "--sarif", "/out/sentinel-report.sarif",
                  "--sbom", "/out/sentinel-sbom.cyclonedx.json",
                  "--json", "/out/sentinel-report.json",
                  "--markdown", "/out/sentinel-report.md"], cmd
  end

  def test_every_gate_option_reaches_the_command
    cmd = H.audit_command(sentinelctl: "s", binary: "b", output_dir: "/o", severity_threshold: "medium",
                          policy: "strict", baseline: "base.json", baseline_key: "KEY",
                          rule_packs: "a.json, b.json\nc.json", rule_pack_keys: ["K1", " "],
                          notes: "notes.json")
    assert_equal "medium", cmd[4]
    assert_equal ["--policy", "strict", "--baseline", "base.json", "--baseline-key", "KEY",
                  "--rules", "a.json", "--rules", "b.json", "--rules", "c.json",
                  "--rules-key", "K1", "--notes", "notes.json"], cmd.drop(13)
  end

  def test_blank_options_are_left_out
    cmd = H.audit_command(sentinelctl: "s", binary: "b", output_dir: "/o", policy: "",
                          baseline: "  ", rule_packs: nil, notes: nil)
    assert_equal 13, cmd.length
  end

  def test_gate_commands
    assert_equal ["s", "protections", "b", "--require", "anti-debug,runtime-guard"],
                 H.protections_command(sentinelctl: "s", binary: "b", required: "anti-debug, runtime-guard")
    assert_equal ["s", "privacy-diff", "old", "new", "--declared", "d.txt"],
                 H.privacy_diff_command(sentinelctl: "s", baseline: "old", manifest: "new", declared: "d.txt")
    assert_equal ["s", "privacy-diff", "old", "new"],
                 H.privacy_diff_command(sentinelctl: "s", baseline: "old", manifest: "new")
  end

  def test_exit_codes
    assert_equal :passed, H.outcome(0)
    assert_equal :gate_failed, H.outcome(2)
    [1, 3, 64, nil].each { |code| assert_equal :error, H.outcome(code), code.inspect }
  end

  def test_finding_count
    Dir.mktmpdir do |dir|
      path = File.join(dir, "r.json")
      File.write(path, '{"findingCount": 4, "findings": []}')
      assert_equal 4, H.finding_count(path)
      File.write(path, '{"findings": [{}, {}]}')
      assert_equal 2, H.finding_count(path)
      File.write(path, "not json")
      assert_nil H.finding_count(path)
      assert_nil H.finding_count(File.join(dir, "missing.json"))
    end
  end

  def test_run_reports_a_failing_exit_without_raising
    output, status = H.run(["/bin/sh", "-c", "echo hi; exit 2"])
    assert_equal "hi\n", output
    assert_equal 2, status
  end
end
