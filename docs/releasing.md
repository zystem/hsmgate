# Making a release

For a maintainer (either of the two, [GOVERNANCE.md](../GOVERNANCE.md)). A release is a signed tag `vX.Y.Z` on `main`; the workflow [`release.yml`](../.github/workflows/release.yml) does the rest: the tests again, the files (the binary and its FIPS variant, the setup tool, the packages, the deploy archive, the chart, the VEX document), the images on ghcr.io, and then, in the shared workflow `release-program.yml` of [zystem/ci](https://github.com/zystem/ci), the signatures (keyless), the build provenance, the SBOM, `SHA256SUMS`, the check of each of them, and the GitHub release. Nothing needs a secret that a person holds.

## Before

1. `main` is green (the checks of the last run on it) and there is nothing open that must go in. `git pull` on `main`.
2. Choose the number ([Semantic Versioning](https://semver.org/): a fix or a change of documents only is the third number; a new feature the second; a break of compatibility the first, while it is 0.x the second). Read what has gone in since the last tag (`git log vPREV..main --oneline`).

## The release pull request

3. A branch `release-X.Y.Z`. In `CHANGELOG.md` the heading `## Unreleased` becomes `## X.Y.Z — DATE`, and what is missing from it is added (user-visible changes, security fixes with their identifiers).
3a. In `deploy/helm/hsmgate/Chart.yaml` set `version: X.Y.Z` and `appVersion: "vX.Y.Z"` (the workflow packages the chart with the number of the tag whatever the file says; the file keeps the tree honest). In `deploy/helm/hsmgate/README.md` set every `--version` of the two `helm install` commands to `X.Y.Z`.
3b. In `docs/supported-versions.md`: the new release is the latest, the ones before it in its minor are replaced, and the previous minor gets its end date (30 days from this release if it is a new minor, see SECURITY.md).
4. In `vex/hsmgate.openvex.json`: raise `version`, set `timestamp`, and add the images `vX.Y.Z` and `vX.Y.Z-fips` to the products of the statements that hold for them (for example the OpenSSL finding that is `not_affected`). Check it: `go run github.com/openvex/vexctl@v0.4.1 merge vex/hsmgate.openvex.json`. If a scanner has reported a new finding in a shipped component since the last release, account for it in the document (see [security-policies.md](security-policies.md)) or fix it first.
5. Commit with a sign-off (`git commit -s`), push, open the pull request, wait for the checks, merge.

## The tag

6. `git checkout main && git pull`, then a signed annotated tag: `git tag -m "vX.Y.Z" vX.Y.Z` (with `gpg.format ssh`, `user.signingkey` set to your public key and `tag.gpgSign true`; see below), check it with `git tag -v vX.Y.Z`, and push it: `git push origin vX.Y.Z`. The tag starts the workflow `Release`.
7. Wait for it (`gh run watch`). It runs `ci.yml` first and publishes only if that passes.

## After

8. Check what was made, as a user would ([verifying-releases.md](verifying-releases.md)): the assets of the release (binary, FIPS binary, the setup tool, the deb, the rpm, the AppImage, archive, chart, VEX, SBOM, each with a `.intoto.jsonl`, `SHA256SUMS` and `SHA256SUMS.sigstore.json`), `sha256sum -c --ignore-missing SHA256SUMS`, `cosign verify-blob` of `SHA256SUMS`, `gh attestation verify` of each file (with `--signer-workflow zystem/ci/.github/workflows/release-program.yml`), `cosign verify` (cosign 3 or later) and `gh attestation verify oci://…` of both images and of the chart (`oci://ghcr.io/zystem/charts/hsmgate`; make its package public once, like the image's, GitHub: Packages -> hsmgate -> Package settings -> Change visibility), and `govulncheck -mode=binary` on the binary.
8a. Install the deb in a clean container as a user would (`python3 packaging/test/run.py deb debian:13 auto`, with the files of the release in `dist/`), and run the AppImage once (`python3 packaging/test/run.py appimage debian:13`; on a machine where a handler such as AppImageLauncher takes the file in `binfmt_misc`, give it a copy with bytes 8 to 10 zeroed, see [verifying-releases.md](verifying-releases.md)): the Packages workflow does this for every change, a release adds the signatures. `nfpm` and `appimagetool` are pinned in `packaging/build.sh` (the second by a hash); raise them in a pull request of their own.
9. In `compose.yaml` the example image is a release and a digest; Dependabot proposes the bump, merge it.
10. If something is wrong with a release, do not move the tag: fix on `main` and make the next release; say what was wrong in its notes.

## The Go client module

`client/` is a module of its own, `github.com/zystem/hsmgate/client`; its version is not the version of the service. Its tag is `client/vX.Y.Z` (a Go module in a subdirectory needs the directory as the prefix), signed like the others and pushed alone: `git tag -s -m "client/vX.Y.Z" client/vX.Y.Z`, check with `git tag -v`, `git push origin client/vX.Y.Z`. **It does not start the workflow `Release`**, which runs on tags `v*` only (a tag that starts with `client/` does not match). Before it, the job `client` of `ci.yml` must be green on the commit, and the exported names must not break what the README of the module promises. Nothing else is published for it: the proxy at proxy.golang.org takes the module from the tag.

## Setting up the signature of a tag (once)

```bash
git config --local gpg.format ssh
git config --local user.signingkey ~/.ssh/KEY.pub          # your public key (the private one in ssh-agent)
git config --local tag.gpgSign true
```

Add the public key to your GitHub account as a **signing key** (Settings → SSH and GPG keys → New SSH key → Signing Key), so that the tag shows "Verified", and add it, with your GitHub login, to the list in [verifying-releases.md](verifying-releases.md) in a pull request.
