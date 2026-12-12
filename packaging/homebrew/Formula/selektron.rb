# Custom tap (sektronium/homebrew-tap), NOT homebrew-core.
# PREREQUISITE: published v0.1.1 release with the asset below + SHA256SUMS.txt,
# and the placeholder sha256 replaced via ../update-sha256.py.
# Currently ships Linux x86_64 musl only; macOS/ARM are unsupported until
# darwin/arm64 release assets are published.
class Selektron < Formula
  desc "Deterministic MCP audit, policy containment, and SSRF protection"
  homepage "https://github.com/sektronium/selektron"
  url "https://github.com/sektronium/selektron/releases/download/v0.1.1/selektron-x86_64-unknown-linux-musl"
  version "0.1.1"
  # PLACEHOLDER — 64 zeros by design: fails closed on download until the
  # real v0.1.1 release digest is written by update-sha256.py.
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license "Apache-2.0"

  depends_on arch: :x86_64

  livecheck do
    url :stable
    strategy :github_latest
  end

  def install
    odie "selektron v0.1.1 publishes a Linux x86_64 (musl) binary only; macOS/ARM assets are not yet available" unless OS.linux?

    bin.install "selektron-x86_64-unknown-linux-musl" => "selektron"
  end

  def caveats
    <<~EOS
      Static Linux x86_64 musl binary only. No macOS/ARM asset in this version.
    EOS
  end

  test do
    assert_match "selektron 0.1.1", shell_output("#{bin}/selektron --version")
    # ssrf exit codes: 0 = public, 1 = non-public (blocked)
    system bin/"selektron", "ssrf", "8.8.8.8"
    assert_equal 1, shell_output("#{bin}/selektron ssrf 169.254.169.254; echo $?").strip.to_i
  end
end
