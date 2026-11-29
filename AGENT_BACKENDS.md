# Codex and Claude Code on Android

This is a proposed integration, not a claim of live support. Preserve the existing offline 1.91 baseline. Codex and Claude Code earn each capability independently.

## First implementation: offline, in-app fixture

1. Add a provider-neutral session interface for start, text deltas, completion, error and stop. Use one adapter per provider and keep the existing Codex path intact. Start with fake adapters exercised by tests, not credentials or network access.
2. In a debug-only Android test screen, show a dummy counter and a draft box. Let each adapter propose a named action from a tiny allowlist, such as incrementing the counter or replacing that fixture's dummy draft. The app owns the widget and asks for approval before each action. Avoid shell access, arbitrary coordinates, other apps, screen capture and accessibility permissions in this milestone.
3. Test both adapters against the same cases: valid action after approval; rejection; malformed and unsupported actions; stale, duplicate and out-of-order events; cancellation and late events after Stop. Keep the current short, revocable session limits. Test that one provider cannot affect another provider's session. Keep text, screenshots and credentials out of logs.

## After the offline test

Use a separately authorized desktop-host connection for the first live test. Keep provider credentials on the desktop. Use documented provider interfaces and verify the supported authorization and billing arrangements before connecting. Start with one stream of text and tested cancellation, then connect only the dummy Android controls above. Do not add provider-triggered shell or filesystem actions to the phone.

Broader Android computer use is a separate milestone. Start with single-app screen sharing, direct Android consent for each capture session, a visible sharing indicator and Stop that revokes the session. Keep sensitive screens and unrelated apps out of scope, and treat observation and input as separate permissions. Do not bypass Android or app protections. Validate behavior on a test phone before making any compatibility claim.

References: [Claude Code programmatic interface](https://code.claude.com/docs/en/headless), [Android MediaProjection](https://developer.android.com/media/grow/media-projection).
