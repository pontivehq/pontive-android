# Security

This SDK signs users in and holds their tokens on the device for the apps that import it. A way to
complete a sign-in the app did not start, to get a token or ID token accepted that should be refused,
to read the stored tokens from outside the app, or to make a refresh token be spent twice is a
security issue, not a bug report.

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on this repository. Please do
not open a public issue.

Include the version, the device and Android version, what an attacker sends or controls, and what the
app then accepts or does. We aim to acknowledge reports within three working days.

## What protects this repository

- `main` is protected: every change goes through a reviewed pull request, CI must pass, and history
  cannot be rewritten.
- CI builds with Kotlin and Android lint warnings as errors, and runs the tests on the JVM and on an
  Android emulator.
- Releases are signed and published to Maven Central from a protected environment.
- The library depends only on AndroidX and Kotlin coroutines.

For Pontive's services themselves (sign-in, the APIs, the MCP server), use the same reporting channel.
