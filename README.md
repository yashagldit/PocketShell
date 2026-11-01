# PocketShell is now Thumbdesk

The host agent is released from [yashagldit/Thumbdesk](https://github.com/yashagldit/Thumbdesk), which also holds the install script, Homebrew cask and npm wrapper and explains how to verify each release. Get it at [thumbdesk.com](https://thumbdesk.com).

## Why this repository is still here

Agents older than 2.0.0 and `npm i -g pocketshell` installs update from this repository. It publishes the same signed builds as Thumbdesk's releases, under the same asset names, and an agent that updates from here moves to Thumbdesk's releases by itself. Nothing else changes for you.

## The source in this repository

`crates/` and `mobile/src` are the host agent and app code as of **v1.1.0 (July 2026)**, unchanged since, under the [Apache License, Version 2.0](./LICENSE) (see also [NOTICE](./NOTICE)). They show the pairing and signaling design of that time. Releases after v1.1.0, including everything published here since, are built from a private repository and are not this code; their licence is the [Thumbdesk host agent licence](https://github.com/yashagldit/Thumbdesk/blob/main/LICENSE.md).

Every release here carries a SHA-256 checksum and a Sigstore cosign signature bound to the release workflow, the same way as on Thumbdesk's releases. The verification command is in the [Thumbdesk README](https://github.com/yashagldit/Thumbdesk#verify-a-release-yourself).

Security design and data handling: [thumbdesk.com/security](https://thumbdesk.com/security/). Reports: support@thumbdesk.com.
