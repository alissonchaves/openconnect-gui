require "fileutils"

cask "openconnect-gui" do
  arch arm: "arm64"

  version "2.2.0"
  sha256 "2ce6c6d94453771b896b9d02359a401873b40a87acbe9cb94ce725e12fb61ba3"

  url "https://github.com/alissonchaves/openconnect-gui/releases/download/v#{version}/openconnect-gui-#{version}-macos-#{arch}.zip",
      verified: "github.com/alissonchaves/openconnect-gui/"
  name "OpenConnect for Mac"
  desc "Native macOS client for OpenConnect and OpenVPN"
  homepage "https://gui.openconnect-vpn.net/"

  depends_on arch: :arm64
  depends_on macos: :tahoe

  preflight do
    installed = MacOS.full_version.to_s.split(".").map(&:to_i)
    if (installed <=> [27, 0]) == -1
      raise "OpenConnect for Mac 2.2.0 requires macOS 27.0 or newer; detected #{MacOS.full_version}"
    end

    legacy_paths = [
      "/Applications/OpenConnect-GUI.app",
      "/Applications/OpenConnectMac.app",
      "#{Dir.home}/Applications/OpenConnect-GUI.app",
      "#{Dir.home}/Applications/OpenConnectMac.app",
      "#{Dir.home}/Library/Application Support/OpenConnect-GUI Team/OpenConnect-GUI",
      "#{Dir.home}/Library/Application Support/OpenConnect-GUI Team/OpenConnect VPN",
      "#{Dir.home}/Library/Preferences/gui.openconnect-vpn.net.OpenConnect-GUI.plist",
      "#{Dir.home}/Library/Preferences/OpenConnect-GUI Team.OpenConnect-GUI.plist",
    ]
    legacy_paths.each { |path| FileUtils.rm_rf(path) if File.exist?(path) }
  end

  app "OpenConnectMac.app", target: "OpenConnect for Mac.app"

  zap trash: [
    "~/Library/Application Support/OpenConnect VPN",
    "~/Library/Preferences/net.openconnect-vpn.gui.plist",
    "~/Library/Preferences/net.openconnect-vpn.gui.native.notifications.plist",
  ]
end
