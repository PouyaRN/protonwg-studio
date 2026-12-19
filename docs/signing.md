# Windows signing setup

The source license is GPL-3.0. Windows code signing is a separate service. The SignPath Foundation has its own [eligibility and approval requirements](https://signpath.org/terms).

## Current test policy

The workflow submits the raw executable to the SignPath [REST API](https://docs.signpath.io/build-system-integration) for the `test-signing` policy. It requires the repository secret `SIGNPATH_API_TOKEN` and uses the organization's ID and project slug in the workflow unless `SIGNPATH_ORG_ID` and `SIGNPATH_PROJECT_SLUG` are set.

The Windows executable in [v1.4.0](https://github.com/PouyaRN/protonwg-studio/releases/tag/v1.4.0) has a timestamped self-signed certificate with subject `CN=ProtonWG Studio, O=PouyaRN, OU=Open Source`. The default SHA-256 certificate fingerprint in [the verifier](../scripts/verify-test-signature.sh) is `924BAF30180FB2C811B5D0D37D68793A040FC399363D611C9609B8DE84A78D4E`. When rotating the test certificate, confirm the new fingerprint in SignPath before setting `SIGNPATH_TEST_SHA256`. Never install an unverified certificate as a trusted root.

## Moving to production signing

For an existing test project, check whether a production policy and a publicly trusted certificate are already available in SignPath. If necessary, [apply to the Foundation](https://signpath.org/apply) with the repository, published releases, [code signing policy](../README.md#code-signing-policy) and evidence of project usage. Approval is discretionary. The Foundation is the publisher for builds signed with its certificate.

A trusted signature identifies the publisher. [Microsoft Defender SmartScreen](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation) also evaluates download reputation and may still warn on new files. Changing a workflow variable cannot establish trust for an existing download.

1. Confirm Foundation approval and an active production certificate in SignPath. Enable MFA for the project team, assign approvers and ensure the API user can submit requests without granting it approval rights.
2. Configure the [GitHub trusted build integration](https://docs.signpath.io/trusted-build-systems/github) and link this repository. Set the policy's origin restrictions for the project's release tags and configure approval requirements.
3. Configure a ZIP artifact containing the single file `ProtonWG-Studio-Windows-x64.exe` at its root. In SignPath, enforce the product name `ProtonWG Studio` and matching product and file versions for each release. Starting with 1.1.1 the build embeds these values and checks them before upload. Set the repository variable `SIGNPATH_ARTIFACT_CONFIGURATION_SLUG` if this is not the project's default configuration.
4. Set `SIGNPATH_RELEASE_SHA256` to the production signer's SHA-256 certificate fingerprint as 64 hex digits. Set `SIGNPATH_POLICY_SLUG` to the exact production policy slug last.
5. For the next reviewed version tag, check the Signing Request's origin, commit and artifact in SignPath before approving. The action waits up to an hour. Publication requires a valid Authenticode chain, timestamp and expected signer. Failed production verification never falls back to test signing.

## Checking a downloaded release

Compare the file's SHA-256 digest with the corresponding release checksum. Inspect Authenticode separately. These checks answer different questions.

```powershell
$file = ".\ProtonWG-Studio-Windows-x64.exe"
Get-FileHash -Algorithm SHA256 -LiteralPath $file
$sig = Get-AuthenticodeSignature -LiteralPath $file
$sig | Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
```

A test build can have an intact file signature and an untrusted certificate chain. To verify the test pin and signature on Ubuntu 24.04 with OpenSSL and osslsigncode installed, run `bash scripts/verify-test-signature.sh ProtonWG-Studio-Windows-x64.exe` from this repository.
