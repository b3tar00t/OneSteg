<p align="center">
  <img src="onesteg.png" alt="OneSteg Logo" width="180"/>
</p>

````markdown
# 🥚 OneSteg — Advanced Steganography Detection Toolkit (Beta)

[![Release](https://img.shields.io/badge/release-0.9.0--beta-orange.svg)](#)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](#)

**OneSteg** is a modular steganalysis framework built for **CTFs, digital forensics, and OSINT investigations**.  
It automatically detects and decodes hidden data from files (images, audio, documents, etc.) using layered pipelines of extractors and decoders.

> 🚧 **Status:** Beta Release — actively tested and evolving rapidly.

---

## 🚀 Key Features

- 🔍 **Pipeline-Based Analysis:** Chain detectors → extractors → decoders → analyzers.  
- 🧠 **Automatic Flag Detection:** Detects and extracts flags like `CTF{...}` with a user-supplied regex.  
- 🧩 **Multi-decoder Engine:** Base64, Base85/ASCII85, ROT13/ROT47, XOR brute (gated), raw/trailing-data parsing, and more.  
- 🖼️ **Format-Aware Extraction:** PNG tEXt/iTXt chunks, trailing data after IEND, EXIF comments, audio LSB hooks, etc.  
- 🚀 **CLI-first design:** Simple commands, readable results, optional deep (expensive) mode.  
- 🔒 **Safe defaults:** Expensive decoders are opt-in via `--deep` to avoid long runs.

---

## 💻 Installation

Clone the repository and install in editable mode for development:

```bash
git clone https://github.com/b3tar00t/OneSteg.git
cd OneSteg
pip install -e .
````

Install development/test dependencies (optional):

```bash
pip install -r requirements-dev.txt
```

> **Note:** Tests and coverage files are kept out of the published package by `.gitignore`.

---

## 🧰 Usage

### Basic Example

Provide a file and the flag regex (both required):

```bash
onesteg --file "tests/samples/steg_meta.png" --flag-format "CTF\{[A-Za-z0-9_]+\}"
```

### Verbose Output

Add `--verbose` to get detailed pipeline logs:

```bash
onesteg --file "tests/samples/steg_meta.png" --flag-format "CTF\{[A-Za-z0-9_]+\}" --verbose
```

Example verbose output:

```
Note: Expensive decoders detected and will be skipped. Use --deep to enable them.
🧩 Pipeline produced 5 analysis result(s)
...
🏁 Flags found:
 - CTF{hidden_in_metadata}  (confidence=1.00)
```

### Deep Mode (Expensive Decoders)

Enable heavy decoders (e.g., XOR brute-force):

```bash
onesteg --file secret.jpg --flag-format "CTF\{[A-Za-z0-9_]+\}" --deep
```

### Helpful Flags

* `--file` (required): Path to the input file.
* `--flag-format` (required): Regex for flag detection (e.g., `CTF\{[A-Za-z0-9_]+\}`).
* `--verbose`: Print step-by-step pipeline progress.
* `--deep`: Enable expensive/long-running decoders like XOR brute force.
* `--report <path>`: Save results to JSON/HTML (to be updated).
* `--stop-on-first-flag`: (to be updated) Exit early when first valid flag is found.

---

## 🧪 Supported Techniques & File Types

| File Type    | Common Techniques                                  |
| ------------ | -------------------------------------------------- |
| PNG          | tEXt/iTXt chunk scanning, trailing data after IEND |
| JPG          | EXIF comment scanning, trailing data               |
| WAV          | PCM LSB extraction, header anomalies               |
| TXT          | Whitespace stego, zero-width characters            |
| ZIP/Archives | Trailing files, appended data                      |

Decoders implemented: Base64, Base85/ASCII85, ROT13/ROT47, XOR brute (configurable), gzip/zlib, raw binary -> text heuristics.

---

## 🧱 Architecture Overview

```
Input File
   ↓
Detectors (file type, entropy)
   ↓
Extractors (PNGChunk, ImageLSB, AudioLSB, TrailingData, Whitespace)
   ↓
Decoders (BaseEncodings, Compression, ROT, XOR, MagicFile)
   ↓
Flag Finder (user regex)
   ↓
Reporter (console / json / html)
```

* Each stage is modular and pluggable.
* New extractors/decoders can be added under `src/onesteg/extractors/` and `src/onesteg/decoders/`.
* Pipeline orchestration lives in `src/onesteg/core.py`.

---

## 🚧 Beta Notes

* This project is in **public beta**. Expect active development and occasional breaking tweaks to CLI options.
* Expensive decoders are disabled by default; use `--deep` for advanced/long-run analyses.
* Tests are maintained locally; the package excludes the `tests/` directory from published builds.

---

## 🛠 Development & Testing

Run unit tests:

```bash
pytest -q
```

Run tests with coverage:

```bash
pytest --cov=src/onesteg --cov-report=term-missing
```

CI recommended:

* Run unit tests on push
* Produce coverage badges
* Run linter (flake8/ruff) and type checks (mypy) for PRs

---

## 🧭 Roadmap

Planned improvements:

* [ ] Additional extractors for PDF/DOCX/Office metadata
* [ ] Audio/video deep LSB & steganographic transforms
* [ ] Plugin registry & marketplace for community modules
* [ ] Streamlit or web UI for visualization & drag-and-drop analysis
* [ ] Prepackaged binaries and CI release pipelines

---

## 🤝 Contributing

Contributions are welcome. Please:

1. Fork the repo and create a feature branch.
2. Add tests for new extractors/decoders.
3. Run `pytest` and ensure all checks pass.
4. Send a PR and reference the issue/feature request.

---

## 📜 License

MIT License © 2025 b3tar00t

---

## 🙏 Acknowledgements

Inspired by `stegseek`, `zsteg`, and `binwalk` — designed to centralize common steg detection techniques with a modern, modular pipeline and friendly CLI.
