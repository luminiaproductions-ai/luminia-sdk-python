# Luminia AETHOS Commercial Developer CLI (`luminia-aethos-cli`)

[![Version](https://img.shields.io/badge/version-3.0.0-blue.svg)](https://platform.luminiaproductions.com)
[![Status](https://img.shields.io/badge/status-production--ready-emerald.svg)](https://platform.luminiaproductions.com)
[![License](https://img.shields.io/badge/license-commercial-indigo.svg)](https://platform.luminiaproductions.com)

The official commercial developer CLI and SDK for the **Luminia AETHOS - NOVA Sovereign Intelligence Suite**. Designed for high-velocity security research, polyglot software architecture, autonomous vulnerability triage, and deterministic red-team synthesis.

---

## ⚡ Key Capabilities

- **AETHOS - NOVA Model Suite**: Direct access to the official commercial tiers:
  - `aethos-nova-low` (⚡ High-Velocity Tactical Sentinel & Instant Recon)
  - `aethos-nova` (🛡️ Balanced Polyglot Code & Security Architect)
  - `aethos-nova-high` (👑 Deep Multi-Vector Reasoning & Red-Team Synthesis)
- **Instant Operator Onboarding**: Interactive account signup with automatic **Free Preview Credit** grant.
- **Persistent Key & Session Security**: Secure local configuration at `~/.luminia/config.json` with strict `0600` POSIX file permissions.
- **Safe Developer Workspace Tools**: Integrated file reading with line slicing, surgical string patching, file creation, directory navigation, pattern search, and sandboxed shell execution with timeout enforcement.
- **In-Memory Undo History & Diff Previews**: Immediate rollbacks of tool modifications with colored unified diff visualizer.
- **Interactive Cybernetic REPL**: Powered by Rich and Prompt Toolkit, featuring the signature 7-blade diaphragm aperture iris eye banner, real-time status bar, and comprehensive slash command routing.
- **Stripe Billing Integration**: On-demand credit top-ups (€10 to €250) and dedicated monthly enclave subscriptions (€49 to €1499) with live Stripe checkout sessions.

---

## 🚀 Installation

Install the package directly via `pip` or build from source:

```bash
pip install luminia-aethos-cli
```

Or install in editable mode for development:

```bash
git clone https://github.com/luminiaproductions-ai/luminia-cli.git
cd luminia-cli
pip install -e .
```

The CLI entrypoint is registered as `luminia`.

---

## 🔑 Authentication & Quickstart

### 1. Register a New Account

Create an account interactively to automatically activate your **Free Preview Credit**:

```bash
luminia signup
```

Credentials and your API key will be persisted securely to `~/.luminia/config.json`.

### 2. Login with an Existing API Key

```bash
luminia login --key lum_live_YOUR_API_KEY
```

Or log in interactively using your email and password:

```bash
luminia login
```

### 3. Check Account & Credit Balance

Inspect your account email, active tier, credit balance, and Free Preview Credit status:

```bash
luminia status
luminia balance
```

---

## 🛠️ CLI Subcommands Reference

| Subcommand | Description |
| :--- | :--- |
| `luminia signup` | Interactive operator registration; activates Free Preview Credit and saves API key. |
| `luminia login [--key <key>]` | Authenticate using a commercial API key (`lum_live_...`) or interactive email/password. |
| `luminia status` / `balance` | Display account profile, active tier, EUR credit balance, and Free Preview Credit status. |
| `luminia topup [pack_or_tier]` | Display credit packs (€10..€250) & subscriptions (€49..€1499), or generate a Stripe checkout URL. |
| `luminia keys [list\|create\|revoke]` | Manage commercial API keys via `/v1/keys`. |
| `luminia models` | List the 3 official commercial AETHOS - NOVA tiers and pricing. |

---

## 🎯 One-Shot Prompt Execution

Execute queries directly from the shell without entering the REPL:

```bash
# Default tier (AETHOS - NOVA Normal)
luminia "Perform architectural audit of src/auth.py"

# High tier (AETHOS - NOVA High)
luminia -m high "Synthesize proof-of-concept mitigation for CVE-2024-XXXXX"

# Low tier (AETHOS - NOVA Low)
luminia -m low "Enumerate subdomains and open ports from target manifest"

# Disable workspace tools harness
luminia --no-tools "Explain memory safety guarantees in Rust vs C"
```

---

## 💻 Interactive Cybernetic REPL

Launch the interactive developer console by running `luminia` without positional prompt arguments:

```bash
luminia
```

### REPL Features

- **7-Blade Diaphragm Iris Eye Banner**: TrueColor half-block terminal banner with camera aperture opening animation.
- **Live Developer Status Bar**: Real-time display of current tier, EUR balance / Free Preview Credit badge, and workspace tools state.
- **Reasoning Stream Extraction**: Automatically parses `<think>` blocks into dedicated sliding reasoning panels.

### REPL Slash Commands

| Slash Command | Action |
| :--- | :--- |
| `/low` | Switch active model to `aethos-nova-low` (Fast Recon & Sentinel) |
| `/normal` | Switch active model to `aethos-nova` (Balanced Architect) |
| `/high` | Switch active model to `aethos-nova-high` (Deep Multi-Vector Reasoning) |
| `/model [tier]` | Inspect active model details or switch tier (`/model high`) |
| `/status`, `/balance` | Fetch latest account status, EUR balance, and Free Preview Credit |
| `/topup [pack_id]` | View top-up packages or initiate instant Stripe checkout session |
| `/keys [list\|create\|revoke]` | Inspect or manage commercial API keys |
| `/tools [on\|off]` | Enable or disable safe workspace tool execution |
| `/undo [path]` | Revert last file modification tracked in memory and view diff |
| `/eye` | Replay the 7-blade camera aperture iris eye animation |
| `/clear` | Clear terminal screen and re-render banner and status bar |
| `/help` | Display interactive command reference table |
| `/exit`, `/quit` | Terminate REPL session |

---

## 💎 Official Commercial Model Tiers

| Model ID | Public Tier Name | Input / 1M | Output / 1M | Target Capabilities |
| :--- | :--- | :---: | :---: | :--- |
| `aethos-nova-low` | ⚡ AETHOS - NOVA (Low) | €0.50 | €1.50 | High-velocity tactical recon, stream filtering, and fast sentinel checks. |
| `aethos-nova` | 🛡️ AETHOS - NOVA (Normal) | €2.50 | €10.00 | Balanced polyglot code generation, API design, and vulnerability mitigation. |
| `aethos-nova-high` | 👑 AETHOS - NOVA (High) | €8.00 | €28.00 | Deep multi-vector cognitive reasoning, AST synthesis, and red-team exploit analysis. |

---

## 🔒 Security & Privacy Architecture

- **Zero-Data Retention Gateway**: Commercial requests processed via `https://api.luminiaproductions.com` operate under strict zero-data retention enclaves.
- **Safe Execution Boundary**: The workspace tools harness blocks hazardous commands (`rm -rf /`, `mkfs`, fork bombs) and confines operations to safe local directories.
- **Developer Billing Portal**: Manage credit balances, payment methods, and invoices at [https://platform.luminiaproductions.com/portal.html](https://platform.luminiaproductions.com/portal.html).

---

© 2026 Luminia Productions. All rights reserved. Sovereign Intelligence & Offensive Security Architecture.


---

## 🔥 Open-Weight Models & Benchmarks (Luminia Privacy Labs)

Run the Luminia CLI & Sovereign Agentic Harness directly against our open-weight pure-BF16 / `0% Q4` GGUF releases:

- 🤗 **AETHOS Shogun-20B-Apex (`Q6_K`, `0% Q4`, `16.05 GiB` GPU Weights, `393K` `Q8_0` ctx on 24 GB GPU, `38.9 tok/s` @ `260K`):**  
  [`Luminia-productions/AETHOS-Shogun-20B-Apex-GGUF`](https://huggingface.co/Luminia-productions/AETHOS-Shogun-20B-Apex-GGUF)
- 🤗 **AETHOS Cerberus v3.3 (Era-14 Multi-Organ Suite — Shogun-35B + Judge-9B-Vision + Scribe-4B-Oracle):**  
  [`Luminia-productions/AETHOS-Cerberus-v3.3-Era14-GGUF`](https://huggingface.co/Luminia-productions/AETHOS-Cerberus-v3.3-Era14-GGUF)
- 🤗 **HuggingFace Top-Tier Collection:**  
  [`AETHOS Sovereign Intelligence — Top-Tier Releases`](https://huggingface.co/collections/Luminia-productions/aethos-sovereign-intelligence-flagship-releases-6b26bcf39fb1ac3abf0f49be)
- 📊 **Deterministic Evaluation & Benchmark Harness:**  
  [`luminiaproductions-ai/aethos-eval-harness`](https://github.com/luminiaproductions-ai/aethos-eval-harness) · [Live Benchmarks (`luminiaproductions.com/benchmarks/`)](https://luminiaproductions.com/benchmarks/#shogun-20b-apex)

### Quick Connect to Local `Shogun-20B-Apex` (`llama-server`)
```bash
luminia --url http://127.0.0.1:18099 -m aethos-shogun-20b-apex
```
