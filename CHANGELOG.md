# Changes

## 0.5.0 preview

- Run seven offline checks against the MCP stdio gateway and a separate Guard redaction example with `python -I -S -B demo.py`. Add `--json` for automation.
- Run the demo before installing optional dependencies in GitHub Actions.
- Prevent a profile test from resetting Windows environment variables used by later Git commands.
- Add Codex CLI setup and removal instructions, a compatibility report template and contribution guidance.

The basic MCP configuration exposes two calculations. Optional runtime and firewall backends require separate verification. This preview makes no isolation guarantee.
