# Luminia Python SDK and CLI 3.0.1

The `luminia-sdk` package provides a backwards-compatible Python API, the `luminia` command-line client, and a public security engineering toolkit. The default API base is `https://api.luminiaproductions.com/v1`. Set `LUMINIA_API_BASE` to use another compatible gateway and `LUMINIA_API_KEY` to authenticate.

## Install

```bash
python -m pip install luminia-sdk
```

The `luminia` and `luminia-cloud` commands launch the interactive CLI. Use `--help` for options and `--version` to display the installed release.

```bash
luminia --help
luminia models
luminia doctor
luminia "Review the current project for reliability issues"
```

The CLI supports account and key management, interactive and one-shot prompts, repository summaries, tool-assisted coding, and configurable permission modes. Workspace and network actions should be limited to systems and repositories you are authorized to assess.

## Python API

`LuminiaClient` and `AsyncLuminiaClient` remain available from the `luminia` package:

```python
from luminia import LuminiaClient, AsyncLuminiaClient

client = LuminiaClient()  # reads LUMINIA_API_KEY and LUMINIA_API_BASE
response = client.chat_completion(
    messages=[{"role": "user", "content": "Summarize this issue."}],
    model="aethos-palamedes",
)
print(response["choices"][0]["message"]["content"])

async_client = AsyncLuminiaClient()
```

The synchronous client retains `chat_completion`, `list_models`, and `symbiosis_status`, plus the existing constructor options. The asynchronous client remains a configuration holder for compatibility with existing SDK integrations.

## Public model identifiers

The CLI catalog and SDK examples use these product identifiers:

- `aethos-palamedes`
- `aethos-cerberus`
- `aethos-sovereign`

## Security and reconnaissance modules

The public `luminia_cloud` package includes the requested modules:

- `net_ops`: DNS, TLS, HTTP, TCP, local network diagnostics, scoped recon, and optional Shodan lookups via `SHODAN_API_KEY`.
- `ct_radar`: certificate transparency monitoring, authorized scope configuration, certificate history, and surface checks.
- `osint_godseye`: structured open-source intelligence collection and correlation.
- `recon_chain`: staged domain and service reconnaissance.
- `fresh_commit_sentinel`: repository commit and change review.
- `rust_soundness_auditor`: static Rust safety and soundness review.
- `kev_velocity_correlator`: prioritization using public vulnerability advisories and exploitation signals.
- `edge_2026_prober`: HTTP edge and application behavior checks.
- `email_spoof_audit`: SPF, DKIM, and DMARC posture review.
- `doc_verify`, `opsec_scrubber`, `cve_vault`, `cve_vault_intel`, and `vision_xray`: document checks, sensitive-output scrubbing, vulnerability data, dependency review, and local image inspection.
- `tui`, `ui_theme`, `ui_conversation`, `ui_inputbar`, `eye_banner`, and `session_picker`: terminal interface components.
- `config`, `tools`, `cli`, `client`, `agentic_engine`, `mcp_bridge`, `brain_db`, `swarm_board`, `pty_shell`, and `browser_puppeteer`: CLI, API, agent, storage, MCP, shell, and browser support.

The security modules can also be imported directly:

```python
from luminia_cloud.net_ops import run_net_ops
from luminia_cloud.ct_radar import execute_ct_radar_action
from luminia_cloud.osint_godseye import godseye
```

Network tools use explicit targets and scopes. Active checks, port scans, and browser actions should only be used where you have authorization. Shodan features read `SHODAN_API_KEY` from the environment; no key is bundled with the package.

## Configuration

- `LUMINIA_API_KEY`: API credential.
- `LUMINIA_API_BASE`: API base URL; defaults to `https://api.luminiaproductions.com/v1`.
- `SHODAN_API_KEY`: optional Shodan credential for supported enrichment actions.
- `LUMINIA_CONFIG_PATH`: optional path to the CLI configuration file.

CLI settings and local state are stored beneath the current user's home directory unless a supported environment override is provided. CVE feed synchronization can be run with `python -m luminia_cloud.sync_cve_vault_v4 --help`.

## Development

```bash
python -m compileall -q luminia luminia_cloud
python -m pytest -q
```

MIT License.
