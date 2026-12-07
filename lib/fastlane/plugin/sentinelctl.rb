require "fastlane/plugin/sentinelctl/version"

module Fastlane
  module Sentinelctl
    # Loads the plugin's actions and helpers, as fastlane expects of a plugin.
    def self.all_classes
      Dir[File.expand_path("**/{actions,helper}/*.rb", File.dirname(__FILE__))]
    end
  end
end

Fastlane::Sentinelctl.all_classes.each do |current|
  require current
end
