# Supply Chain Security

## Dependencies

| Component | Version | Source |
|-----------|---------|--------|
| Ghidra SDK | 12.0.4 and 12.2 (the release workflow builds a zip for each) | NSA GitHub releases, downloaded over HTTPS by CI (the release workflow verifies the 12.2 archive's published SHA-256; the 12.0.4 archive's checksum is not verified) |
| Java | 21+ (25 for Ghidra 12.2) | Eclipse Temurin, via `actions/setup-java` |
| Gradle | 8.5+ | the version preinstalled on the GitHub Actions runner |

## Build Process

1. Source code is hosted on GitHub
2. CI and release workflows pin every GitHub Action by commit SHA, with the
   release tag in a comment
3. The release workflow compiles every `.slaspec` and fails if any language
   declared in `intelgpu.ldefs` is missing its `.sla` from the zip, or if the
   zip carries anything beyond `data/languages/`, `data/ExtensionPoint.manifest`,
   `lib/`, `extension.properties`, `Module.manifest`, `LICENSE`, `README.md`
   and `PROVENANCE.md`
4. Release artifacts include one extension zip per Ghidra version, a CycloneDX
   SBOM for each (`sbom-ghidra-<version>.json`) and `SHA256SUMS` covering the
   extension zips and the SBOMs
5. No external Maven/Gradle dependencies beyond the Ghidra framework

## Verification

To verify a release:

```bash
# Download release ZIP and SHA256SUMS
sha256sum -c SHA256SUMS

# Verify SBOM
cat sbom-ghidra-12.2.json | python3 -m json.tool
```

## Building from source

The release zip can be rebuilt from the tagged source. Byte-for-byte
reproducibility has not been verified.

```bash
git clone https://github.com/xpu-forge/ghidra-intelgpu.git
cd ghidra-intelgpu
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.0.4_PUBLIC
$GHIDRA_INSTALL_DIR/support/sleigh -a data/languages
gradle buildExtension
sha256sum dist/*.zip
```
