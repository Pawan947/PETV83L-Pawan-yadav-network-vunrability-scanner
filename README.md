# 🔴 AI-Powered Network Vulnerability Scanner & Nmap Red Team Assistant

An interactive **red-team-focused network assessment assistant** built with:

- **Nmap execution and AI analysis**
- **Local network discovery (ARP + OS TTL guess)**
- **Gemini-powered command generation/correction**
- **Optional video-memory context (`MemvidChat`) for vulnerability recall**

> ⚠️ **For authorized penetration testing and security research only.**

---

## ✨ What This Tool Does

This project provides a single interactive CLI (`scan3.py`) that combines recon, scanning, and AI workflows:

### 1) Smart Nmap Assistant Mode
- Run direct `nmap` commands.
- Automatically analyzes scan output with Gemini-based reasoning.
- Suggests vulnerability-focused follow-up actions.

### 2) AI Query Mode (`.` prefix)
- Ask in plain language (for example: `.scan for common web vulnerabilities on 192.168.1.10`).
- Uses LLM + optional memory context to return targeted command guidance.

### 3) Local Network Status Mode (`stat`)
- Auto-detects local interface, gateway, and `/24` range.
- Performs ARP scan to discover active hosts.
- Attempts quick OS fingerprint estimate from ICMP TTL.

### 4) Vulnerability Scan Builder Mode (`vuln`)
- Invokes `scanner_module.run_scan(...)` with `build_video=True`.
- Useful for generating/refreshing memory context artifacts (if your scanner module supports it).

### 5) Gemini Function-Calling Command Mode (`mode2`)
- Uses Gemini tool/function-calling to produce CMD commands.
- Executes returned command locally.
- If command fails, asks Gemini for automatic correction and retries.

---

## 🧰 Core Advantages

- **All-in-one workflow:** recon + scan + AI interpretation in one CLI.
- **Faster operator loop:** type goals in natural language, get actionable commands quickly.
- **Context-aware security reasoning:** optional memory retrieval (video/index) improves relevance.
- **Interactive and practical:** direct execution + instant analysis for iterative assessments.
- **Operator safety guardrails (partial):** direct scanner path restricts non-`nmap` command execution.

---

## 🏗️ Architecture Overview

- **Main entry:** `scan3.py`
- **Primary class:** `NmapRedTeamAssistant`
- **AI stack:**
  - `langchain_google_genai` + `ConversationChain`
  - `google.generativeai` function calling
- **Network recon stack:**
  - `scapy` for ARP/ICMP and route lookup
- **Optional memory stack:**
  - `MemvidChat` (`knowledge_base.mp4` + `knowledge_index.json`)

---

## 📦 Requirements

- Python **3.9+** (recommended)
- `nmap` installed and available in `PATH`
- Google Gemini API key
- Python packages:
  - `langchain-google-genai`
  - `langchain`
  - `langchain-core`
  - `python-dotenv`
  - `google-generativeai`
  - `scapy`
  - Optional: `memvid`
  - Any additional dependency used by your local `scanner_module`

---

## ⚙️ Installation

```bash
# 1) Clone
git clone <your-repo-url>
cd PETV83L-Pawan-yadav-network-vunrability-scanner

# 2) Create virtual env
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate

# 3) Install dependencies
pip install langchain-google-genai langchain langchain-core python-dotenv google-generativeai scapy
# Optional:
pip install memvid

# 4) Ensure nmap is installed
nmap --version
```

Create a `.env` file in project root:

```env
GOOGLE_API_KEY=your_google_gemini_api_key_here
```

---

## ▶️ Run

```bash
python scan3.py
```

On startup, the assistant initializes:
- Gemini LLM
- Conversation memory
- Optional video/index context (`MemvidChat`) if files exist

---

## 💡 Usage Guide

Inside interactive session:

- `help` → show quick usage help
- `exit` → close session
- `. <your prompt>` → AI mode query
- `stat` → network status + ARP map + basic OS guess
- `vuln` → trigger `scanner_module.run_scan()` path
- `mode2` → Gemini function-calling CMD mode
- `nmap ...` → execute direct Nmap command and analyze output

### Example commands

```text
nmap -sV 192.168.1.10
nmap -sC -sV -Pn 192.168.1.0/24
.scan for exposed web admin panels in 192.168.1.0/24
stat
mode2
```

---

## 🧪 Typical Workflow

1. Run `stat` to understand local topology.
2. Execute discovery scan with `nmap`.
3. Let AI analyze results and prioritize findings.
4. Use `.` mode to generate refined next-step commands.
5. (Optional) Use `vuln` and memory assets for richer context.

---

## 📁 Optional Knowledge Memory Files

If present, these files are auto-used:

- `knowledge_base.mp4`
- `knowledge_index.json`

If missing, the tool still works, but without video-memory context enrichment.

---

## 🔐 Security & Legal Notice

This tool can perform active network probing and command execution.

You are responsible for:
- obtaining explicit authorization,
- complying with applicable law and policy,
- using it only in approved environments (lab, CTF, sanctioned pentest).

The authors/contributors are not responsible for misuse.

---

## 🛠️ Troubleshooting

### `GOOGLE_API_KEY` not set
Set it in `.env` or environment export.

### `Nmap not found`
Install Nmap and verify with `nmap --version`.

### `MemvidChat not available`
Install optional dependency (`pip install memvid`) or continue without memory context.

### No hosts shown in `stat`
- Confirm interface is up.
- Ensure target network is reachable.
- Run with sufficient privileges if required by your OS for raw packet operations.

---

## 🤝 Contributing

Contributions are welcome:
- improve prompt robustness,
- add safer command validation,
- expand parser support for Nmap output,
- improve reporting/export features.

Please open issues/PRs with clear reproduction steps.

---

## 📜 License

Add your preferred open-source license here (e.g., MIT).
