# SimplWinCLI

Command-line tools and an MCP server to inspect, build, edit, load and debug Crestron programs.

To set up the toolkit for a user, follow [Agent setup](docs/AGENT-SETUP.md), including its [Rules for live work](docs/AGENT-SETUP.md#rules-for-live-work). For everyday CLI workflows, see [Common tasks](docs/COMMON-TASKS.md).

When authoring SIMPL logic, follow the project's layout. [Check both ends of each join](docs/COMMON-TASKS.md#check-for-missing-connections). Wire used joins and prefix intentional spares with `//`. Aim for 0 errors, 0 warnings and 0 notices. Report any remaining compiler messages.

To contribute, see [Contributing](docs/CONTRIBUTING.md): the checks to run, the [package layout](docs/CONTRIBUTING.md#package-layout) and how pull requests are handled. The [CI workflow](.github/workflows/ci.yml) shows the environment the tests run in.
