lib = File.expand_path("lib", __dir__)
$LOAD_PATH.unshift(lib) unless $LOAD_PATH.include?(lib)
require "fastlane/plugin/sentinelctl/version"

Gem::Specification.new do |spec|
  spec.name          = "fastlane-plugin-sentinelctl"
  spec.version       = Fastlane::Sentinelctl::VERSION
  spec.authors       = ["Sentinel Den"]
  spec.email         = ["mk@sentinelden.com"]
  spec.summary       = "Audit iOS and Android builds with sentinelctl, the free SentinelDen Studio CLI, and fail the lane on findings."
  spec.homepage      = "https://sentinelden.com/audit"
  spec.license       = "MIT"
  spec.metadata      = {
    "source_code_uri" => "https://github.com/sentinelden/fastlane-plugin-sentinelctl",
    "changelog_uri" => "https://github.com/sentinelden/fastlane-plugin-sentinelctl/blob/main/CHANGELOG.md",
    "rubygems_mfa_required" => "true"
  }

  spec.files         = Dir["lib/**/*.rb"] + %w[README.md LICENSE CHANGELOG.md]
  spec.require_paths = ["lib"]
  spec.required_ruby_version = ">= 2.6"

  spec.add_development_dependency("fastlane", ">= 2.200.0")
  spec.add_development_dependency("minitest", ">= 5.0")
  spec.add_development_dependency("rake")
end
