# Notes for Claude Code

- Use the `frontend-design` skill only when the maintainer asks for it by name. Do not start it on your own for other work on the site.
- When you open a pull request for the maintainer, squash merge it yourself once every CI check has passed and there are no conflicts or open review comments. Do not ask first. If a check fails, find the cause and never skip the check.
- Do not merge pull requests from Dependabot or from other people, or any change to a package version. A person reviews those, as `SECURITY.md` promises.
