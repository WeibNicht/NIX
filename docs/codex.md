# Use NIX with Codex CLI

Start in the checkout after running the [offline demo](../README.md). Use an unused server name. This registration persists in the active Codex configuration. Keep Python and the checkout at the same paths.

### Windows PowerShell

```powershell
$python = python -c "import sys; print(sys.executable)"
$gateway = (Resolve-Path .\nix.py).Path
codex mcp add nix-local -- $python -I -S -B $gateway --mcp --require-reason
```

### Linux or macOS

```sh
codex mcp add nix-local -- "$(python3 -c 'import sys; print(sys.executable)')" -I -S -B "$PWD/nix.py" --mcp --require-reason
```

### Verify and remove

1. Run `codex mcp list` and restart the client. Look for `netmask` and `tcp_flags` in the tool inventory.
2. Ask “Use only nix-local netmask to calculate the IPv4 /24 mask. Use purpose calculate and reason Calculate a subnet mask.” Expect `255.255.255.0`. A model can answer from memory, so inspect the tool trace.
3. For deterministic denial cases run `python -I -S -B demo.py`.
4. To remove the registration run `codex mcp remove nix-local` and restart the client.

Tested on Windows with Codex CLI 0.180.0-alpha.5.1 in a disposable configuration. The app server discovered both tools. The demo sends MCP messages directly to NIX. It does not test model behavior. Codex can still invoke other tools according to its own settings. This guide leaves Guard hooks disabled.
