# Releasing

Releases follow [authsignal-ios](https://github.com/authsignal/authsignal-ios), without CocoaPods. Swift
Package Manager installs from git tags, so a release is its `vX.Y.Z` tag.

1. Label each PR `feature`, `fix`, `breaking` or `chore`. Release Drafter keeps a draft release with the
   changes and the version it suggests. While the SDK is 0.x, `breaking` bumps the minor version.
2. Bump `TerminalController.sdkVersion` to the version you're releasing, in a PR. The SDK reports it to
   Authsignal as `device.sdkVersion`.
3. Once that's on `main`, run the **Release** workflow from the Actions tab. It publishes the draft as
   `v` + `sdkVersion`, and refuses if that tag already exists. Never move or delete a released tag.
