# Contributing to SentinelScan

Thank you for your interest in contributing to SentinelScan! We welcome community contributions to help improve this network security tool.

To ensure a smooth collaboration, please follow the guidelines below.

---

## 🛠️ Local Development Setup

SentinelScan is built with Python 3.13. You can set up your development environment locally with the following steps:

1. **Clone the repository**:
   ```bash
   git clone https://github.com/LalitBairwa/SentinelScan.git
   cd SentinelScan
   ```

2. **Create and activate a virtual environment**:
   - **Windows**:
     ```powershell
     python -m venv .venv
     .venv\Scripts\activate
     ```
   - **macOS / Linux**:
     ```bash
     python -m venv .venv
     source .venv/bin/activate
     ```

3. **Install development dependencies**:
   ```bash
   pip install --upgrade pip
   pip install -e .[dev]
   ```

---

## 💻 Coding Standards & Quality

We maintain high code quality standards to ensure reliability, security, and type safety:

- **Type Hints**: All public functions and methods must have type annotations.
- **Docstrings**: We use Google-style docstrings for all modules, classes, and functions.
- **Linter & Formatter (Ruff)**: We enforce rules via `ruff`.
- **Static Type Checking (Mypy)**: All code must check clean under `mypy`.

### Formatting and Linting

Before pushing your changes, run Ruff to analyze code style and automatically apply safe fixes:
```bash
# Check code style and formatting
ruff check src tests

# Format code automatically
ruff format src tests
```

### Static Type Checks

Verify type safety using Mypy:
```bash
mypy src tests
```

---

## 🧪 Running Tests

We write comprehensive unit and integration tests using `pytest`. Before opening a pull request, ensure that all tests pass locally:

Run tests with PYTHONPATH configured so packages are resolved correctly:
- **Windows (PowerShell)**:
  ```powershell
  $env:PYTHONPATH="src"
  pytest
  ```
- **macOS / Linux**:
  ```bash
  PYTHONPATH=src pytest
  ```

To check coverage report:
```bash
pytest --cov=src/sentinelscan
```

---

## 🚀 Creating Pull Requests

When you are ready to submit your contribution, please follow this workflow:

1. Create a descriptive branch for your feature or bug fix:
   ```bash
   git checkout -b feature/my-cool-feature
   ```
2. Commit your changes with clear, descriptive commit messages.
3. Push to your branch and open a Pull Request (PR) against the `main` branch.
4. Ensure the GitHub Actions CI build passes for your PR. A maintainer will review your work shortly!

---

## ⚖️ License

By contributing, you agree that your contributions will be licensed under the project's [MIT License](LICENSE).
