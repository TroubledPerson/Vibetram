# Vibetram contributor guide

These instructions apply to Codex, Claude Code, and human contributors. Read [README.md](README.md) and [CI_STATUS.md](CI_STATUS.md) before changing runtime or build behavior.

- Start from the current source, not the historical ZIP. The Android frontend is in `android/`, pinned native sources in `codex-rs/`, and build/CI helpers in `ci/`.
- Use a separate branch for each task. Keep changes focused, preserve upstream notices and source provenance, and use pull requests for review. Do not push to main, launch guarded qualification builds, sign an APK, or publish a release without maintainer authorization for that operation.
- Preserve toolchain pins, disk and process guards, offline manifest policy, and disabled release state. Do not introduce real credentials, production endpoints, signing material, or device logs into the repository.
- Run the relevant existing tests and distinguish fixture, package, emulator and physical-device evidence. Report the exact commands and what remains unverified.
- For work on agent selection and Android interaction, follow the staged plan in [AGENT_BACKENDS.md](AGENT_BACKENDS.md). Do not assume the providers have the same protocol, capabilities, authentication or billing.
