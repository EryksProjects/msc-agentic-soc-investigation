# Agentic AI for Security Log Analysis and Incident Investigation

## Overview

This repository contains the implementation developed for my MSc Computer
Science dissertation at Bournemouth University.

The project investigates whether a specialised agentic AI system can support
Windows event log analysis and incident investigation when compared with
general-purpose AI assistants. Instead of relying on one large prompt, the
system follows an iterative SOC-style workflow: it loads an event dataset,
collects evidence with focused investigation tools, stores reviewed findings in
evidence memory, reasons about what to investigate next, and then produces a
structured Security Operations Centre (SOC) investigation report.

The project was evaluated using ten publicly available Windows event log
datasets from the Mordor project and compared against ChatGPT, Claude, and
Gemini using a consistent evaluation framework.

## Project Objectives

The project aims to:

- Develop a specialised agentic AI system for Windows event log analysis.
- Automate evidence collection using dedicated investigation tools.
- Use evidence memory to ground investigation reasoning and reporting.
- Generate structured SOC investigation reports.
- Reduce unsupported conclusions by tying findings to retrieved evidence.
- Compare the proposed system against existing general-purpose AI assistants.

## Key Features

- Agentic investigation workflow using LangGraph
- Deterministic Windows event log investigation tools
- LLM-assisted tool selection and reasoning
- Evidence memory for reviewed investigation findings
- MITRE ATT&CK-focused report generation
- Investigation timeline and hypothesis assessment
- Runtime, token usage, and estimated API cost tracking
- Saved reports, traces, metrics, and full investigation outputs
- Evaluation workflow for investigation quality and hallucination assessment

## Technologies Used

- Python
- LangGraph
- LangChain
- OpenAI API
- python-dotenv
- Windows Event Logs
- Mordor datasets
- MITRE ATT&CK Framework

## Repository Structure

```text
.
├── agent.py              # Final report and hypothesis generation
├── main.py               # Baseline deterministic evidence-summary entry point
├── src/                  # Agent state, graph, tools, reasoning, and loaders
├── tests/                # Focused tool tests and full agent evaluation script
├── data/                 # Local datasets, not committed by default
├── output/               # Baseline evidence summaries
├── results/              # Agent reports, traces, metrics, and run outputs
├── requirements.txt      # Python dependencies
├── README.md
└── .env.example          # Safe example environment file
```

## How the System Works

The investigation follows an iterative workflow rather than a single
prompt-response interaction.

1. A Windows event log dataset is loaded.
2. The events are normalised into structured Python data.
3. The graph collects an initial Event ID summary.
4. The reasoning step selects the next investigation tool.
5. The selected tool retrieves focused evidence from the logs.
6. Important evidence is stored in evidence memory.
7. An LLM-generated investigation update summarises the latest findings.
8. The graph repeats until the investigation is marked complete.
9. The final report is generated from evidence memory, with raw tool outputs
   used only as fallback context.

This approach is designed to make the investigation more auditable. The final
conclusions should be supported by evidence collected during the workflow rather
than by unsupported model assumptions.

## Installation

Clone the repository:

```bash
git clone https://github.com/EryksProjects/msc-agentic-soc-investigation/tree/main
cd soc-agent
```

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install the required packages:

```bash
pip install -r requirements.txt
```

## Configuration

Create a local `.env` file from the provided example:

```bash
cp .env.example .env
```

Then edit `.env` and add your own OpenAI API key:

```text
OPENAI_API_KEY=your_api_key_here
```

The real `.env` file is ignored by git so API keys are not uploaded to GitHub.

## Running the Full Agent

Run the full LangGraph investigation agent on the default dataset:

```bash
python tests/test_full_agent.py
```

Run the full agent on a specific dataset:

```bash
python tests/test_full_agent.py data/D_01.json
```

The script prints each investigation iteration, selected tool, reasoning
summary, latest investigation note, completed tools, hypotheses, token usage,
estimated cost, and the final SOC report.

## Running the Baseline Extractor

The project also includes a simpler deterministic baseline workflow:

```bash
python main.py D_01.json
```

This loads a dataset from the `data/` folder, extracts a broad evidence summary,
and saves a Markdown report in `output/`.

## Outputs

Full agent runs save evaluation artefacts to:

- `results/reports/<dataset>_report.txt`
- `results/traces/<dataset>_trace.txt`
- `results/metrics/<dataset>_metrics.json`
- `results/<dataset>_full_output.txt`

The clean report file contains the dataset name, completed tool order,
hypotheses, runtime, token totals, estimated cost, and final SOC report. The
trace file preserves the step-by-step investigation reasoning.

## Investigation Tools

The agent uses focused tools to collect evidence from Windows event logs:

- Event ID summary
- Host extraction
- User extraction
- Process event extraction
- Command-line extraction
- PowerShell event extraction
- Network and remote-administration event extraction
- Registry event extraction
- Service and scheduled-task extraction
- Keyword search

These tools are deterministic. The LLM is used for reasoning, evidence
summarisation, tool selection, hypothesis assessment, and final report writing.

## Datasets

The evaluation was performed using Windows Event Log datasets from the Mordor
project. These datasets simulate known attack behaviours and provide a basis
for comparing investigation quality across different AI systems.

The `data/` folder is ignored by git by default, so datasets should be placed
there locally before running the agent.

## Evaluation

The proposed system was evaluated against:

- ChatGPT
- Claude
- Gemini

Each system analysed the same ten Windows event log datasets using a consistent
evaluation framework.

Performance was compared using:

- Investigation score
- Hallucination assessment
- Response time
- Token usage and estimated API cost for the proposed agent

## Dissertation Context

This repository accompanies my MSc Computer Science dissertation:

**Evaluating Agentic AI Systems for Security Log Analysis and Incident
Investigation**

The research explores whether a specialised agentic workflow can improve the
quality, structure, and reliability of AI-assisted cybersecurity investigations
compared with general-purpose AI assistants.


## Future Work

Potential future improvements include:

- Integration with Endpoint Detection and Response (EDR) platforms
- Support for network and cloud telemetry
- Multi-agent investigation workflows
- Larger-scale testing with operational SOC data
- User studies involving professional security analysts

## License

This repository is provided for academic and research purposes.
