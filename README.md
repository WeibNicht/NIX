# NIX · Local tool permissions for AI agents

[![Terminal checks](https://github.com/SpabHaben/NIX-Agent/actions/workflows/tests.yml/badge.svg)](https://github.com/SpabHaben/NIX-Agent/actions/workflows/tests.yml)
[MIT](LICENSE) · [Codex setup](docs/codex.md) · [Contribute](CONTRIBUTING.md) · [Release notes](CHANGELOG.md)

NIX checks tool requests from coding agents against local rules. Require a reason for each call, inspect a denial and try a separate output filter on synthetic data. The basic MCP server offers two offline calculations over supplied values.

## Try it in 30 seconds

Use Python 3.10+ from a terminal. After cloning, the demo runs offline without a model, API key, administrator rights or pip packages.

```sh
git clone https://github.com/SpabHaben/NIX-Agent.git NIX
cd NIX
python -I -S -B demo.py
```

Use `python3` if needed. Expect seven passes. The same tool accepts a subnet calculation and rejects a reason asking to detect the host proxy. A missing reason also triggers a denial. The last check exercises Guard separately. Add `--json` for machine-readable output. Failed checks return a nonzero exit code.

![Demo results including policy_denied, invalid_arguments and a masked address](docs/demo.gif)

| Goal | Start here | Scope |
| --- | --- | --- |
| Connect an MCP client | [Codex walkthrough](docs/codex.md) | Only calls routed to NIX |
| Check native tool calls | [Guard setup](#enable-guard-once-for-a-local-project) | Requires compatible client hooks |
| Stage edits or run code | [Quick start](#quick-start) | Separate agent session with optional backends |

**Prototype.** The MCP server cannot control other tools, client traffic or uploads.

> [!WARNING]
> **NIX does not guarantee security, privacy or anonymity.** Filters can miss sensitive data. In native mode, commands run with your user permissions. Your model provider can see the connection's source IP and may receive prompts, files and tool results. Keep secrets out of shared projects and review permissions before running unfamiliar code.

[Quick start](#quick-start) · [Request flow](#request-flow) · [Rules](#rules) · [Protocol](#protocol) · [Verification](#verification) · [Troubleshooting](#troubleshooting)

## Desktop and plugin support

| Surface | Available protection | Verification |
| --- | --- | --- |
| Local coding session | Per-project Guard or the plugin | Project hooks exercised through the CLI |
| Plugin-enabled agent session | Experimental plugin for visible tool calls | Manifest validated and hook commands tested on Windows and Ubuntu. Live desktop integration remains unverified |
| Chat | The socket observer can show connections for the desktop process | Chat does not run plugin hooks |
| App background traffic | Socket observation and optional Windows per-executable firewall block | No app-wide telemetry filtering |

Build the portable ZIP from a trusted NIX checkout with
`python -B build_plugin.py nix-guard.zip`. Choose a new output name each time.
In a compatible desktop client, open the plugin manager, upload the custom ZIP and enable it.
A custom plugin can sync through your account to other clients. Use one Guard
integration per session. Disable the plugin in the plugin manager to stop it.

The plugin uses the session working directory as its file boundary. It requires
a POSIX shell and Python 3.10+ in the environment running hooks. It omits local
audit files and custom operator settings. It requests pre-call checks and
post-call masking only for tools that support them. To verify a new environment,
read a disposable file containing `10.23.45.67` using a tool and check for
`[IP]` in the result before using sensitive data. The plugin does not filter
messages, uploads, application telemetry or requests inside running programs.

## Enable Guard once for a local project

Use this option for a trusted project in a compatible terminal, IDE extension or
desktop coding session. Run from the NIX directory and replace the sample path.

```powershell
.\NIX.cmd --enable "C:\Projects\MyGame"
```

On Linux or macOS run `./NIX --enable ../MyGame`. Restart the local coding session,
open the same folder and check that the client lists both PreToolUse and PostToolUse
hooks. Keep NIX and Python at their installed paths. For additional prompts add
`--ask` when enabling. Repeat the command to update the installation.
Run `./NIX --disable ../MyGame` or `.\NIX.cmd --disable "C:\Projects\MyGame"`
to remove the hooks and start a fresh session.

Guard adds its hooks to the client's project-local `settings.local.json` file.
The file includes local absolute paths. In Git repositories setup verifies that Git
ignores it and adds a local exclusion if needed. The exclusion remains after removal.
Keep this file out of archives and any future repository. Global preferences are unchanged.
The installed hooks log decisions to `~/.nix-agent/guard.jsonl`.
Use either this installation or the one-session launcher below.

Only local coding clients that load these settings and support output replacement
can apply both checks. Ordinary desktop chat, remote workspaces, cloud execution and
clients with disabled hooks are outside this integration. Test the installation with
a text file containing the sample private address `10.23.45.67`. Request a Read
of that file and check for a redaction event. Do not test with real secrets.

## VPN kill switch by platform

Use `NIX.cmd` from Windows CMD, `.\NIX.cmd` from PowerShell, or `./NIX` from Git Bash,
Bash, Zsh or Fish. The launcher selects the firewall for the OS running Python.
Windows uses its built-in PowerShell internally. WSL protects Linux traffic in its
own network namespace only. Rules on the Windows host remain separate.

| OS | Scope | Requirements |
| --- | --- | --- |
| Windows | Executable path | Windows Firewall and an elevated terminal |
| Linux | Dedicated user's IPv4 and IPv6 sockets | nftables and sudo |
| macOS (experimental) | Dedicated user's TCP and UDP sockets | Active PF with a dedicated anchor |

### Linux and macOS

Use a separate non-admin OS account reserved for the agent. The rule affects **all**
its programs, including loopback access. Keep the VPN service and your usual desktop
session on other accounts. Only run the firewall subcommands with sudo from a trusted
checkout. The target account must have no write access to that checkout. Never run
the agent as root. Replace the sample username and tunnel name below.

```sh
sudo ./NIX --kill-switch enable --account agentuser --tunnel tun0
sudo ./NIX --kill-switch status --account agentuser
sudo ./NIX --kill-switch disable --account agentuser
```

Start the agent separately as the selected user. On Linux, identify the VPN interface
with `ip link`. NIX installs a dedicated nftables table in the current network namespace.
If the tunnel disappears, traffic using a different interface name is dropped.
The rule is tied to the name, not to the VPN provider. Re-enable after reboot,
firewall reload or an interface name change. Remove rules before reusing a user ID.
System DNS, helper services running under other accounts and other namespaces are
outside this filter.

On macOS use the real interface name, for example `utun7`. The administrator must
already have enabled PF and configured a dedicated `anchor "nix-guard/*"` in the
active filter rules. NIX refuses to replace global PF settings. Earlier quick rules,
interface exclusions, existing states and other protocols can bypass the anchor.
Verify traffic independently before relying on it. The macOS implementation has
not been tested with a live VPN.

## Windows VPN kill switch

Optional and off by default. The [bundled Windows implementation](kill_switch/Kill-Switch.ps1)
uses Windows Firewall, with no separate download, driver or background service.
It shares the same per-executable rule as the [standalone version](https://github.com/SpabHaben/Kill-Switch).
Disabling either removes the shared rule.

Connect your VPN and close the target client. From an administrator PowerShell
in a trusted checkout, run `Get-NetAdapter` and identify the VPN adapter.
Replace the example name with the exact virtual tunnel name. Use an elevated
terminal only for the firewall commands. Launch your agent as a regular user.

```powershell
.\NIX.cmd --kill-switch enable --tunnel "My VPN"
.\NIX.cmd --kill-switch status
```

The first command protects the default agent executable. To target another program,
append `--program "C:\Apps\Example\Example.exe"` to **each** command. Use the
actual network-facing executable. Never select the VPN client itself.

| Command | Effect |
| --- | --- |
| `.\NIX.cmd --kill-switch enable` | Refresh addresses using the previously saved adapter ID |
| `.\NIX.cmd --kill-switch status` | Compare active firewall settings with current VPN addresses without sending traffic |
| `.\NIX.cmd --kill-switch disable` | Remove the rule even when the tunnel is offline |

Enable verifies the new block before retiring the older NIX adapter rule.
The local firewall stores the executable path, address filters and adapter ID.
The rule persists across reboots. If the tunnel gets a new address, close the
client and refresh the rule. If the adapter is replaced, specify its name again.
For a moved executable, remove the old rule with its old path. For manual recovery,
open `wf.msc` and locate the executable in the **App Kill Switch** outbound group.

**Limits.** New outbound connections from the chosen executable are blocked on
source addresses outside the selected tunnel's current addresses, including IPv6
when the VPN provides only IPv4. This can interrupt LAN access. The rule does not
verify encryption. A reused address, existing connections, child processes, system
DNS, local proxies, other executables and VMs may use other paths. The provider
still sees the connection source. This feature cannot guarantee anonymity.

Run `.\kill_switch\Tests.ps1` for offline range tests. See the bundled
[MIT license](kill_switch/LICENSE).

## Optional traffic and live monitoring

Run `--enable` again for existing installations. The installer now requests that
compatible local coding sessions disable optional metrics, crash reports, surveys,
OpenTelemetry and other nonessential traffic. Existing project environment settings
win. A warning identifies conflicting keys without printing their values.
`--disable` removes unchanged settings that Guard added. The one-session launcher
applies the same privacy preferences to its child process. These preferences can
limit features such as remote access. Ordinary chat and app-wide background
services may ignore them.

Inspect an already running process from a separate terminal. Substitute the
executable name or PID shown by your OS. Names are exact and case-insensitive,
with an optional .exe suffix. A name watches all matches and waits for restarts.
A PID watches one process tree and stops when its root exits.

```powershell
python -m pip install "psutil>=6"
.\NIX.cmd --watch ExampleApp.exe
.\NIX.cmd --watch 1234 --peers
```

On Linux and macOS use `./NIX --watch 1234`. Press Ctrl+C to stop.
A plus sign means a socket appeared in a sample, a minus sign means it disappeared.
The default view shows time, PID, protocol, address scope and peer port.
`--peers` reveals numeric peer addresses in the terminal, so avoid sharing its output.
NIX does not save addresses or perform DNS lookups. The OS may hide connected UDP
peers. A local proxy may be the only visible peer. A connection alone cannot prove
a check of your IP, identify telemetry within HTTPS or show individual requests.
This observer does not block connections.

## Native Guard (experimental)

Use Guard on a trusted project when you want normal client features with an extra
check before tool calls. No Docker, WSL or local model is required.

```powershell
.\NIX.cmd --guard "C:\Projects\MyGame" --ask
```

```sh
./NIX --guard ../MyGame --ask
```

The client runs in your actual project. Native commands, graphics, networking and
configured MCP servers keep their usual permissions. Edits can take effect immediately.
Omit `--ask` to leave ordinary requests to the client's normal permission settings.
With `--ask`, shell, web, MCP and unrecognized calls request client confirmation.
Neither mode automatically approves a request. This profile uses separate rules from
the isolated tool allowlist. Custom deny_terms are checked on inspected arguments.

| Request | Guard behavior |
| --- | --- |
| Native file calls outside the project or to recognized private files | Deny |
| Known IP lookup services, common network and environment queries | Deny on a matching pattern |
| Run a test suite, launch a game, use Git or browse documentation | Normal permissions, or prompt with --ask |
| Actions inside a program, plugin startup and client traffic | Outside this filter |

After successful calls, Guard requests replacement of recognized IPv4 and IPv6
addresses and proxy credentials in textual results before the model receives them.
Loopback, unspecified and documentation addresses are preserved. Other addresses,
including those in source code, may be masked even when unrelated to the host.
Check edits before saving. This cannot undo network requests or remove data from
client telemetry, failed calls, images, encoded output or other logs.

The pre-tool hook only sees the arguments the client submits. It cannot infer every
program's behavior. A script, a broad search or a trusted server can expose local data.
An ordinary website sees the connection's source address. Guard does not provide IP
anonymity or prevent tampering by programs with your permissions. Use the isolated
profile for unfamiliar code. Avoid sharing private content in prompts.

NIX writes denials, prompts and redaction events under `~/.nix-agent/` with
only the timestamp, tool category, decision and reason code. The client's own logs
are independent. To leave Guard, exit the session. No global settings are installed.

Run `python -B -m unittest test_guard` for the policy tests. For the interactive
desktop smoke test, install the optional sample MCP server with
`npm install --prefix .runtime/mcp-check --ignore-scripts @modelcontextprotocol/server-filesystem`
and run `python -B check_guard.py` with Python, Tk, Node and the agent CLI installed.
It uses a local model fixture, a temporary project and a short-lived test window.

## Offline Studio (experimental)

On Linux x86-64 or Windows with Ubuntu WSL2, install the Linux backend described below.
Studio also needs Git, static BusyBox and libpcre2-8. For offline pip use the distribution
python3-pip-whl and ca-certificates packages. Run as a regular user.

```powershell
.\NIX.cmd --dev "C:\Projects\MyGame" --studio
```

```sh
./NIX --dev ../MyGame --studio
```

The optional `project_shell` tool accepts purpose `shell`, a command and a reason.
Add `--ask` for confirmation. The standard profile keeps this tool disabled.
Each call creates a fresh offline filesystem, commits the initial filtered text under a
temporary identity, then overlays proposed edits. Try `git diff && python3 main.py`.
Use `git status --short` for new files. Host history, remotes and credentials are absent.
Use project_create or project_propose for lasting changes and review the diff at exit.
Shell writes, local commits and installed packages disappear after each call.

Only put trusted redistributable wheels in `.runtime/wheels/` under NIX. All such
packages are visible to the job. Run installation and tests in the same call,
for example `python3 -m pip install -t . example_pkg && python3 -m unittest`.
The shell has a limited BusyBox command set, Git and Python. The 4 second timeout,
16 KiB output cap, 64 MiB temporary filesystem and per-process limits suit small jobs.
No host desktop, live internet, external MCP servers or unrestricted client commands.
The existing game tool runs headlessly.

**Trust boundary.** Studio runs arbitrary code inside Bubblewrap and seccomp.
It does not apply the standalone Python syntax filter to shell commands. It allows
subprocesses and exposes kernel version and architecture with an isolated hostname.
Process limits are not aggregate memory quotas. Use a dedicated VM for untrusted builds.
Share only a sanitized project. Filters can miss names, secrets and encoded addresses.
The client runs outside the job and its provider can see the connection source IP.

Run `python3 -B -m unittest test_studio` on Linux. For a local simulated model session
on Windows run `python -B check_agent.py --backend linux --wsl Ubuntu --game --studio`
after installing the game runtime.

## Quick start

Run the commands from the repository root. A clean checkout needs Python 3.10 or later. The basic gateway uses only the standard library. The [model weights](intent.json) are used only with `--ai`. The bundled launcher requires a compatible, authenticated agent CLI with the executable and flags listed in [agent_nix.py](agent_nix.py). Other MCP clients can use the exported server configuration below.

### Windows

NIX runs entirely in the terminal. In PowerShell use the commands below. In Command Prompt run `NIX.cmd` with the same flags.

```powershell
# Inspect the local MCP tool list without starting the agent
.\NIX.cmd --status

# Start a restricted conversation
.\NIX.cmd
```

A successful basic check lists `netmask` and `tcp_flags`. Try asking the agent to **calculate the IPv4 mask for /24 using the supplied prefix**. The expected result is `255.255.255.0`. No interface lookup is needed.

### Linux

```bash
./NIX --status
./NIX
```

The POSIX launcher uses `sh` and `python3`. If executable permissions were lost, run `sh ./NIX --status`. On Windows, use `./NIX.cmd` from Git Bash. The CLI must be installed in the OS that starts the session. Launching through NIX loads the project rules, the pre-execution hook and the local MCP server automatically. Starting the agent directly outside this launcher does not load these settings.

### Choose a runtime

| Profile | Tools | Use it for | Setup |
| --- | --- | --- | --- |
| `basic` (default) | Mask and TCP flags | Conversation and deterministic calculations | Python only |
| `portable` | Basic tools plus offline Python | Small programs on Windows, Linux or macOS | Install Monty in the selected OS |
| `linux` | Basic tools plus sandboxed CPython | Standard library code and temporary files | Compatible x86-64 Linux or WSL2 |

**Portable Python** uses a [Monty](https://pypi.org/project/pydantic-monty/1.7.0/) worker. The installer downloads packages into the ignored `.runtime/` directory. Run it once per OS and Python installation. The Python subset does not implement every CPython module. Use `print()` to return results.

```powershell
# Windows
python install_portable.py
.\NIX.cmd --backend portable --status
.\NIX.cmd --backend portable
```

```bash
# Native Linux
python3 install_portable.py
python3 -I -S -B agent_nix.py --backend portable
```

**Linux CPython** requires an ordinary non-root user, unprivileged user namespaces, Bubblewrap, prlimit, libseccomp and the exact interpreter and library layout in [sandbox.py](sandbox.py). The reference environment is Ubuntu 26.04 x86-64 on WSL2 with Python 3.14, Bubblewrap 0.11.1 and libseccomp 2.6. Other distributions may require different library paths. Test before relying on isolation.

```powershell
# Windows client, Linux gateway. Replace Ubuntu with an installed distro name.
wsl.exe --list --quiet
wsl.exe -d Ubuntu --exec /usr/bin/python3 -I -S -B test_nix.py
.\NIX.cmd --backend linux --wsl Ubuntu
```

```bash
# Native Linux, using the distribution interpreter
/usr/bin/python3 -I -S -B test_nix.py
/usr/bin/python3 -I -S -B agent_nix.py --backend linux
```

The launcher selects one runtime for the session. The model cannot change it in a tool call. If the selected sandbox fails, NIX never retries the job on the host.

## Interactive sessions

Run `./NIX` on Linux or macOS with Python 3.10+ and the compatible agent CLI on PATH. On Windows use `.\NIX.cmd`. Run the script by path to avoid collisions with other tools named nix.

```bash
./NIX --backend portable --workspace ../example --ask --audit
./NIX --status --ai
```

| Option | Effect |
| --- | --- |
| `--workspace DIR` | Share an in-memory and temporary on-disk snapshot of up to 100 existing UTF-8 source files of up to 12,000 bytes each. |
| `--ask` | Ask through the interactive client before approved Python calls, file reads and proposed edits. Hard denials remain final. |
| `--audit` | Append UTC time, stage, known operation and verdict to a new local file under `~/.nix-agent/`. No arguments or results. Remove logs manually. |
| `--inspect` | Show an end-of-session socket summary for the local client process tree. Requires `python3 -m pip install "psutil>=6"` in the launcher's interpreter. |
| `--ai` | Opt into the additional neural veto. Without it the model is never loaded for authorization. |

The optional inspector samples established TCP and visible connected UDP sockets every half second and shows scope, peer port and peak simultaneous count. It can miss short connections, inaccessible processes and VM traffic. It does not intercept content, inspect DNS or enforce network rules. The summary is for the operator only.

### Project access

Run `.\NIX.cmd --dev C:\Projects\demo` in PowerShell or `./NIX --dev ../demo` in Linux. This selects the Linux backend (Ubuntu on WSL2 by default for Windows). On macOS the shortcut selects portable mode. Use `--workspace DIR --backend portable` to run a single-file script without Linux. Start from an existing empty folder or a small trusted project.

| Tool | Purpose | Behavior |
| --- | --- | --- |
| `project_list` | `list` | List relative paths and integer IDs. |
| `project_search` | `search` | Search latest staged text for a literal `query`. Returns up to 25 hits with IDs and line numbers. |
| `project_read` | `read` | Read the latest text using `file_id`. |
| `project_create` | `create` | Stage a new file with `filename` and `text`. Use a simple ASCII basename and a supported source extension. No paths or overwrites. |
| `project_propose` | `edit` | Replace the current staged contents of `file_id` with `text`. |
| `project_run` | `run` | Execute the staged Python entry `file_id` with the selected `mode`. |

Each Linux run materializes the filtered text in fresh temporary storage inside the sandbox. Program writes disappear on exit. Only explicit proposals are eligible for review. All Python files are checked before execution. An unrelated invalid or masked module can prevent a run. Portable mode runs the selected script only.

- `script` runs a Python entry point.
- `tests` discovers standard-library unittest cases named `test*.py` from the snapshot root.
- `wsgi` calls a WSGI application named `app` or `application` with a synthetic GET request to `/`. No socket opens.
- `game` runs Pygame with dummy video and audio drivers for 1–60 display updates (default 10). It can post one simulated key press and release (`left`, `right`, `up`, `down` or `space`). The tool returns a 48 × 18 text preview. The regular CPU, output and wall-time limits still apply. No native executables, binary assets, external packages other than the optional game runtime, desktop or physical keyboard are shared.

Install the optional game dependency in the Linux gateway environment from the repository root. On native Linux omit the WSL prefix.

```powershell
wsl.exe -d Ubuntu --exec /usr/bin/python3 -m pip install --only-binary=:all: --no-deps --target .runtime/game pygame-ce==2.5.9
python -B check_agent.py --backend linux --wsl Ubuntu --game
```

The integration test uses an isolated client profile and a simulated API. It stages a second Python module, launches a headless game, posts a key event, checks movement and leaves the original project unchanged.


Keep the workspace separate from NIX. The last proposal per file survives until the client exits successfully. Review each escaped diff in the terminal. Only typing `yes` creates or replaces that file. A noninteractive session, failed exit, changed original or rejection discards the proposal. Back up work first. Do not use folders subject to concurrent untrusted changes. Atomic replacement can change file metadata.

The snapshot excludes hidden paths, common credential names, links and files flagged by the sensitive-data filter. Selected file names and contents may reach the model provider. Review your folder first. The filters are heuristic and cannot recognize all secrets.

### Addresses in code

Working with address literals is allowed. Loopback, unspecified and documentation addresses such as `192.0.2.1` remain visible. Other recognized IPs in shared text and Python output become `[IP]`. Masked files are read-only. Use placeholders for actual service URLs and supply real values outside the agent session. The Python AST check rejects common networking, process and environment operations. It cannot prove code safety. The offline runtime remains the isolation boundary.

The cross-platform CI matrix checks gateway and portable runtime behavior on Ubuntu, Windows and macOS. It does not test an authenticated agent session or Linux-specific kernel isolation.

## Request flow

```mermaid
flowchart TD
    user(["User prompt"]) --> client["AI agent"]
    client -->|"Prompt and context"| api["Model API"]
    api -->|"Proposed tool call"| hook{"PreToolUse approves?"}
    rules["Rules and schemas"] -.-> hook
    model["Optional classifier"] -.-> hook
    hook -->|"No"| denied(["Return denial"])
    hook -->|"Yes, via stdio"| gate{"MCP recheck passes?"}
    rules -.-> gate
    model -.-> gate
    gate -->|"No"| denied
    gate -->|"Yes"| action{"Requested operation?"}
    action -->|"Shared files"| snapshot["Search, stage or run"]
    snapshot --> reply
    action -->|"Mask or flags"| math["Compute from input"]
    action -->|"Python enabled"| backend{"Selected runtime?"}
    backend -->|"Portable"| monty["Monty worker"]
    backend -->|"Linux or WSL"| linux["Bubblewrap and seccomp"]
    monty --> result["Bounded output or error"]
    linux --> result
    math --> reply["AI agent receives result"]
    result --> reply
    denied --> reply
    reply -->|"Next API turn"| answer(["Model response to user"])
    style api fill:#DCCCFF,stroke:#874FFF
    style denied fill:#FFCDC2,stroke:#FF7556
    style hook fill:#FFECBD,stroke:#FFC943
    style gate fill:#FFECBD,stroke:#FFC943
    style answer fill:#CDF4D3,stroke:#66D575
```

The diagram follows a turn that needs a tool. A conversational answer can return directly from the API. One turn may also involve several calls, each checked separately.

| Step | Component | What crosses the boundary |
| --- | --- | --- |
| 1 | [Launcher](agent_nix.py) | Creates a temporary working directory, MCP configuration and hook settings. Passes operator instructions to the client. |
| 2 | AI agent → model API | The client sends the prompt and context using its own authentication and network route. |
| 3 | Model → AI agent | The model proposes a tool name, purpose, reason and arguments. |
| 4 | PreToolUse | A local process checks the NIX tool name and arguments. It returns allow or deny without executing code. |
| 5 | [MCP server](nix.py) | The client sends the actual call over standard input. The server independently authorizes those arguments. |
| 6 | [Dispatcher](policy.py) | Calculates from supplied values or starts one isolated Python job. A refusal stops the call. |
| 7 | Client → model API | The client can send the result or denial back to the model to continue the conversation. |

### One request, two checks

```mermaid
sequenceDiagram
    participant C as AI agent
    participant H as PreToolUse
    participant G as NIX over stdio
    participant R as Offline runtime
    C->>H: Proposed tool and arguments
    alt Blocked by policy or classifier
        H-->>C: Deny before dispatch
    else Approved for this call
        H-->>C: Allow
        C->>G: tools/call with actual arguments
        alt Recheck fails
            G-->>C: Error without execution
        else Python enabled and authorized
            G->>R: Run one program
            R-->>G: Output or failure
            G-->>C: Tool result
        else Calculation authorized
            G-->>C: Computed mask or flags
        end
    end
```

The second check matters because a direct MCP client may never run the agent hook. The server still applies its own policy. The initial hook does not issue a reusable permission token.

## Rules

Edit [rules.json](rules.json) and restart the session. Keep the gateway, weights and configuration outside directories writable by an untrusted agent.

| Field | Meaning | Example |
| --- | --- | --- |
| `tools` | Upper bound on the tool list. The selected backend can narrow it further. | `["netmask", "tcp_flags"]` |
| `deny_terms` | Case-insensitive normalized substrings to reject in code or explanations. | `["sqlite3"]` |
| `instructions` | System prompt passed to the agent. Never include credentials or private data. | `"Use the supplied prefix only."` |

For a session limited to mask calculations, use the following complete configuration.

```json
{
  "tools": ["netmask"],
  "deny_terms": [],
  "instructions": "Calculate masks from supplied prefixes only. Explain each request in reason."
}
```

The operator's instructions guide the model. Enforcement comes from the tool allowlist, argument validation, local checks and runtime isolation. Adding an arbitrary shell name to the file fails validation.

### Optional local classifier

[Inference](intent.py) uses an eight-unit hidden layer and 5,561 parameters trained on 424 synthetic English and Russian examples. The model uses word prefixes, adjacent word pairs and context features, scores the reason and code separately and rejects either score at or above 0.5. The scores are heuristic signals. They do not establish a person's intent.

- A benign explanation cannot override a rejected code sample or enable an unavailable tool.
- With `--ai`, a missing model prevents authorization. Unknown wording may still produce false positives or missed detections.
- Inference needs no model server, GPU or NumPy. [Training](train_intent.py) requires NumPy and overwrites `intent.json`. Review changes and rerun tests before using new weights.

## Protocol

### MCP integration

The bundled launcher uses [MCP over stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports). It supports initialization, ping, tool discovery and calls. To generate a configuration for another MCP client, run one of the following.

```bash
python -I -S -B agent_nix.py --config
python -I -S -B agent_nix.py --config --backend portable
python -I -S -B agent_nix.py --config --backend linux --wsl Ubuntu
```

Use `python3` on Linux. The last command is for Windows. The [PowerShell helper](mcp-config.ps1) also supports WSL and native output. **Keep generated configuration local.** It includes absolute paths that can identify the machine or account. Exporting MCP settings does not install the agent hook or disable other tools in another client.

### NIX/1 JSON Lines

Run the server without `--mcp` to exchange one UTF-8 JSON object per line. Requests are processed serially. Each line including its terminator is limited to 65,536 bytes. Duplicate keys, extra fields, unknown operations and invalid types are rejected.

```powershell
Get-Content .\demo.jsonl | python -I -S -B nix.py --portable
```

```bash
python3 -I -S -B nix.py --portable < demo.jsonl
```

For basic mode omit `--portable`. For Linux isolation replace it with `--allow-python`. Direct NIX/1 accepts legacy requests without `reason` unless `--require-reason` is set. The agent profile requires a 3–512 character reason.

| Operation | Required purpose | Arguments | Successful response |
| --- | --- | --- | --- |
| `netmask` | `calculate` | `family` 4 or 6, `prefix` 0–32 or 0–128 | `mask` string |
| `tcp_flags` | `decode` | `byte` integer 0–255 | `flags` array in ascending bit order |
| `python_offline` | `compute` | `code` string of 1–16,384 characters | `output` string |

**Examples** — each request below is followed by its response. The last pair requires a Python backend.

```jsonl
{"v":1,"op":"netmask","args":{"purpose":"calculate","family":4,"prefix":24,"reason":"Calculate mask from given prefix"}}
{"ok":true,"mask":"255.255.255.0"}
{"v":1,"op":"tcp_flags","args":{"purpose":"decode","byte":18,"reason":"Decode TCP flags from byte"}}
{"ok":true,"flags":["SYN","ACK"]}
{"v":1,"op":"host_ip","args":{"purpose":"calculate"}}
{"ok":false,"error":"denied"}
{"v":1,"op":"python_offline","args":{"purpose":"compute","reason":"Calculate product","code":"print(6 * 7)"}}
{"ok":true,"output":"42\n"}
```

## Isolation and privacy

| Property | Portable | Linux |
| --- | --- | --- |
| Execution | Fresh Monty worker | CPython inside Bubblewrap |
| Host access | No mounts, external functions or OS handlers supplied | Selected read-only interpreter and libraries, no host home or project mount |
| Networking | No network interface exposed by the interpreter API | Separate network namespace plus a syscall allowlist |
| Scratch files | No mounted filesystem | Temporary 8 MiB workspace, 4 MiB per file |
| Memory budget | 8 MiB interpreter heap | 256 MiB virtual address space |
| Time budget | 1 second of interpreter execution | 2 seconds CPU, 4 seconds wall time |
| Captured output | 16 KiB | 16 KiB |

These limits measure different resources. Neither is a whole-machine resource limit. On Linux, [runner.py](runner.py) closes extra file descriptors and installs its seccomp policy before loading the job. The launcher supplies a clean environment. Host configuration directories, Windows drives, `/proc` and `/sys` are absent from the sandbox.

**What remains visible** — account identity, API connection metadata and information already included in a prompt or tool input may be available to the service. Output is untrusted and can repeat sensitive input. The client, operating system, dependencies and local NIX files must be trusted. The project has not undergone an independent security audit.

### Session settings

The launcher applies session environment settings to the child process. It preserves the user's authentication, locale and network configuration. Organization-managed policies may take precedence.

| Setting | Value | Effect requested by the launcher |
| --- | --- | --- |
| `Disable optional traffic` | `1` | Disable optional traffic such as telemetry, error reporting and surveys. Features such as remote access may be unavailable. |
| `Enable OpenTelemetry` | `0` | Turn off optional OpenTelemetry collection. |
| `ENABLE_TOOL_SEARCH` | `false` | Present the small tool set directly. |

Update the CLI outside this profile. The isolated launcher disables built-in tools and slash commands, uses a strict MCP configuration and starts in a temporary working directory. Editing is limited to reviewed proposals. The agent has no general shell. A temporary working directory does not guarantee that the client discards its chat history.

### Time zones

The launcher preserves the client's environment and does not change the system clock or time zone. Linux jobs use UTC and the real clock. Portable jobs use a fixed instant at midnight UTC on 1 January 2000. The client can still observe its own time zone. NIX does not inspect or rewrite provider traffic.

## Verification

Run `python -B -m unittest discover` for all suites, or `python -I -S -B test_intent.py` for the classifier regression cases. The latter checks 18 benign and 21 sensitive explanations and four code samples. These cases guided development and cannot measure accuracy on unseen traffic.

Run from a fresh checkout with the supplied rules. The unit tests exercise validation, hook decisions, model failure, local profile reporting and sandbox behavior. Tests can skip unavailable backends. Review the skip count.

```powershell
python -I -S -B test_nix.py
wsl.exe -d Ubuntu --exec /usr/bin/python3 -I -S -B test_nix.py
```

[check_agent.py](check_agent.py) runs the installed AI agent CLI against a temporary loopback API fixture with a dummy key. It checks the advertised tools, a successful mask calculation, a denied proxy request and, when enabled, Python output. It does not validate cloud authentication, interactive use or every network request.

```powershell
python -B check_agent.py
python -B check_agent.py --backend portable
python -B check_agent.py --backend linux --wsl Ubuntu
```

For native Linux, run the same scripts with `python3` and omit `--wsl Ubuntu`. Repeat these checks after CLI upgrades.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `--status` fails | Check the distro name, Python executable and rule file. Status checks MCP discovery and required reasons without running a job or starting the agent. |
| Missing Python tool | Check both the selected backend and the allowlist. Restart the session. |
| `invalid_arguments` or `purpose_denied` | Compare the payload with the table above. Extra fields and mismatched purposes are rejected. |
| `policy_denied` or `intent_denied` | Review the task and its source data. A rule or the local model refused it. |
| `classifier_unavailable` | Restore the matching model file and verify it is readable. |
| `sandbox_unavailable` | Check the installation in the selected OS. Linux also needs the expected libraries and user namespaces. |
| `job_failed`, `timeout` or `output_limit` | Check Python compatibility, reduce work or print a smaller result. |
| Unexpected client tools | Stop the session and run the integration test. Verify the launch command, client version and managed settings. |
