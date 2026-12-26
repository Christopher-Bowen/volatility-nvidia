# Reporting a security issue

For a suspected vulnerability, use **Security → Report a vulnerability** on the project's GitHub
repository if available. Otherwise, ask a maintainer for a confidential reporting channel before
sharing details. Keep vulnerability details out of public issues and pull requests.

Include the affected package, Python and Volatility versions, the command with invented paths, and
the expected and observed behavior. Use a minimal synthetic input that demonstrates the problem.
The [sample maps](examples/synthetic/README.md) are a starting point for schema issues.

Never attach RAM or VRAM images, extracted buffers, real maps, manifests, symbol dumps or raw logs.
They can expose credentials, process information, system identifiers and evidence paths. Review even
short excerpts for identifying data before sharing them.
