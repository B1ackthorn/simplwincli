# Security

On the Security tab, choose **Report a vulnerability**. If that option is unavailable, open an issue asking only for a private reporting channel. Keep vulnerability details, credentials, transcripts and customer programs out of public issues.

SimplWinCLI handles Crestron Master Installer logins and processor credentials, and it can load programs onto live processors. The most useful reports cover credential handling, the MCP server's sign-in and access checks, and anything that could load a program onto the wrong processor.

Only the latest 0.x release gets fixes.

## Optional CH5 example

Only `examples/ch5-panel` uses npm. Run `npm ci --ignore-scripts` and `npm audit` there. Keep credentials out of the build directory. The [packaging script](../examples/ch5-panel/build_panel.py) writes the listed files to a local archive. It never extracts archives or connects to a panel.

The example pins a [patched i18next](https://github.com/i18next/i18next/security/advisories/GHSA-6jcc-5g8w-32mx) for the npm install. This override leaves Crestron’s prebuilt JavaScript unchanged. The panel uses static labels. Keep untrusted translation data out of the panel and review the vendor bundle before adding translations.
