require "minitest/autorun"
require "tmpdir"
require "fileutils"
ENV["FASTLANE_SKIP_UPDATE_CHECK"] = "1"
ENV["FASTLANE_DISABLE_COLORS"] = "1"
require "fastlane"
require "fastlane/plugin/sentinelctl"

# Drives the action with a stand-in sentinelctl that records its arguments and
# exits with whatever code the test asks for.
class SentinelctlAuditActionTest < Minitest::Test
  ACTION = Fastlane::Actions::SentinelctlAuditAction
  FAKE = <<~'SH'.freeze
    #!/bin/bash
    printf '%s|' "$@" >> "$FAKE_LOG"; echo >> "$FAKE_LOG"
    cmd="$1"; shift
    case "$cmd" in
      audit)
        while [ $# -gt 0 ]; do
          if [ "$1" = "--json" ]; then printf '{"findingCount": 3, "findings": [{}, {}, {}]}' > "$2"; fi
          shift
        done
        echo "audit summary"; exit "${FAKE_AUDIT_EXIT:-0}" ;;
      protections) echo "gate: protections"; exit "${FAKE_PROTECTIONS_EXIT:-0}" ;;
      privacy-diff) echo "changes: 1"; exit "${FAKE_PRIVACY_EXIT:-0}" ;;
    esac
    exit 64
  SH

  def setup
    @dir = Dir.mktmpdir("sentinelctl-plugin")
    @log = File.join(@dir, "calls.log")
    @fake = File.join(@dir, "fake-sentinelctl")
    File.write(@fake, FAKE)
    File.chmod(0o755, @fake)
    @binary = File.join(@dir, "My App.ipa")
    File.write(@binary, "ipa")
    @out = File.join(@dir, "out")
    ENV["FAKE_LOG"] = @log
    %w[FAKE_AUDIT_EXIT FAKE_PROTECTIONS_EXIT FAKE_PRIVACY_EXIT].each { |k| ENV.delete(k) }
    Fastlane::Actions.lane_context.clear
  end

  def teardown
    FileUtils.rm_rf(@dir)
  end

  def run_action(options = {})
    params = { binary: @binary, output_dir: @out, sentinelctl_path: @fake }.merge(options)
    ACTION.run(FastlaneCore::Configuration.create(ACTION.available_options, params))
  end

  def calls
    File.exist?(@log) ? File.readlines(@log, chomp: true).map { |line| line.split("|") } : []
  end

  def file(name, body = "x")
    path = File.join(@dir, name)
    File.write(path, body)
    path
  end

  def test_a_clean_run_sets_the_outputs
    result = run_action
    assert_equal 0, result[:exit_code]
    assert_equal 3, result[:finding_count]
    assert_empty result[:gates_failed]
    context = Fastlane::Actions.lane_context
    assert_equal 3, context[Fastlane::Actions::SharedValues::SENTINELCTL_FINDING_COUNT]
    assert_equal File.join(@out, "sentinel-report.sarif"), context[Fastlane::Actions::SharedValues::SENTINELCTL_SARIF_PATH]
    assert_equal ["audit", @binary, "--min", "high"], calls.first.first(4)
  end

  def test_a_failed_gate_fails_the_lane_after_every_gate_has_run
    ENV["FAKE_AUDIT_EXIT"] = "2"
    error = assert_raises(FastlaneCore::Interface::FastlaneError) do
      run_action(require_protections: ["anti-debug"],
                 privacy_manifest: file("new.xcprivacy"),
                 privacy_manifest_baseline: file("old.xcprivacy"))
    end
    assert_match(/findings at high or above/, error.message)
    assert_equal %w[audit protections privacy-diff], calls.map(&:first)
    assert File.file?(File.join(@out, "sentinel-protections.txt"))
    assert File.file?(File.join(@out, "sentinel-privacy-diff.txt"))
  end

  def test_every_failed_gate_is_named
    ENV["FAKE_PROTECTIONS_EXIT"] = "2"
    ENV["FAKE_PRIVACY_EXIT"] = "2"
    result = run_action(fail_build: false, require_protections: "anti-debug,runtime-guard",
                        privacy_manifest: file("new.xcprivacy"), privacy_manifest_baseline: file("old.xcprivacy"))
    assert_equal 2, result[:gates_failed].length
    assert_equal ["protections", @binary, "--require", "anti-debug,runtime-guard"], calls[1]
  end

  def test_report_only_when_fail_build_is_false
    ENV["FAKE_AUDIT_EXIT"] = "2"
    result = run_action(fail_build: false)
    assert_equal 2, result[:exit_code]
    assert_equal 1, result[:gates_failed].length
  end

  def test_bad_input_stops_the_lane_even_when_reporting_only
    ENV["FAKE_AUDIT_EXIT"] = "1"
    assert_raises(FastlaneCore::Interface::FastlaneError) { run_action(fail_build: false) }
  end

  def test_the_privacy_diff_compares_the_older_manifest_first
    old = file("old.xcprivacy")
    new = file("new.xcprivacy")
    declared = file("changes.txt", "")
    run_action(privacy_manifest: new, privacy_manifest_baseline: old, privacy_manifest_declared: declared)
    assert_equal ["privacy-diff", old, new, "--declared", declared], calls.last
  end

  def test_a_privacy_manifest_needs_its_baseline
    error = assert_raises(FastlaneCore::Interface::FastlaneError) do
      run_action(privacy_manifest: file("new.xcprivacy"))
    end
    assert_match(/together/, error.message)
    assert_empty calls
  end

  def test_a_missing_sentinelctl_says_how_to_install_it
    error = assert_raises(FastlaneCore::Interface::FastlaneError) do
      run_action(sentinelctl_path: File.join(@dir, "no-such-sentinelctl"))
    end
    assert_match(%r{brew install sentinelden/tap/sentinelctl}, error.message)
  end

  def test_unknown_values_are_refused_before_anything_runs
    assert_raises(FastlaneCore::Interface::FastlaneError) { run_action(severity_threshold: "urgent") }
    assert_raises(FastlaneCore::Interface::FastlaneError) { run_action(require_protections: ["telepathy"]) }
    assert_raises(FastlaneCore::Interface::FastlaneError) { run_action(policy: "lenient") }
    assert_raises(FastlaneCore::Interface::FastlaneError) { run_action(binary: File.join(@dir, "missing.ipa")) }
    assert_empty calls
  end
end
