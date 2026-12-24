# haql-insight-cpp — Pipeline Data Intelligence CLI

**haql-insight-cpp** is a C++17 command-line tool for pipeline data intelligence: data classification, secure analysis, encrypted vault management, and audit logging. Provides a sandboxed environment for processing sensitive data with egress monitoring and redaction.

---

## Features

- **Data Classification** — Automatic detection of PII, secrets, and credentials in structured data
- **Encrypted Vault** — AES-based encrypted key-value store for secrets management
- **Audit Logging** — Comprehensive audit trail with severity levels
- **Input Sanitization** — Path traversal prevention, SQL injection prevention, command injection prevention
- **File Sandbox** — Restrict I/O to allowed directories
- **Egress Monitoring** — Firewall-style monitoring of data leaving the system
- **Data Redaction** — Automatic redaction of sensitive patterns
- **DataFrame Engine** — Column-aware data loading, querying, and export (CSV, JSON, Zstd)

---

## Build

```bash
pip install haql-insight-cpp     # builds from source; requires OpenSSL dev headers
```

### Dependencies

- C++17 compatible compiler (GCC >= 9, Clang >= 10)
- CMake >= 3.20
- OpenSSL (required)
- libcurl (optional)

### Build

```bash
mkdir -p build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . -j$(nproc)
```

---

## Usage

```bash
# Analyze a CSV file for sensitive data
haql-insight analyze data.csv

# Query a dataset
haql-insight query data.csv --select "column1, column2" --where "value > 100"

# Encrypt and store a secret
haql-insight vault set API_KEY "sk-..."

# Retrieve a secret
haql-insight vault get API_KEY

# Run with sandbox (restrict I/O to /tmp)
haql-insight --sandbox /tmp analyze data.csv
```

---

## Architecture

```
src/
  main.cpp                    Entry point
  cli.cpp                     CLI argument parsing
  commands.cpp                Command dispatch
  data_engine.cpp             DataFrame loading, querying, saving
  vault.cpp                   Encrypted key-value store
  math_util.cpp               Math utilities
  security/
    sanitizer.cpp             Path/SQL/command sanitization
    audit.cpp                 Audit logging
    classifier.cpp            Data sensitivity classification
    sandbox.cpp               File sandbox for safe I/O
    monitor.cpp               Security monitoring
    egress.cpp                Egress firewall
    redactor.cpp              Sensitive data redaction

include/haql_insight/
  types.h                     Core types: DataFrame, Row, ColumnInfo, Sensitivity
  cli.h                       CLI interface
  commands.h                  Command definitions
  data_engine.h               Data engine interface
  vault.h                     Vault interface
  math_util.h                 Math utilities
  security/                   Security module headers
```

### Data Classification

The classifier scans data for patterns including:

| Category | Patterns |
|----------|----------|
| PII | Email addresses, phone numbers, SSN, credit card numbers |
| Secrets | API keys, passwords, tokens, private keys |
| Credentials | Username/password pairs, connection strings |

### Sensitivity Levels

| Level | Description |
|-------|-------------|
| Public | No restrictions |
| Restricted | Internal use only |
| Critical | Highest protection, requires audit trail |

---

## Dependencies (vendored)

- CLI11 2.4.2 — Command-line parsing
- nlohmann/json 3.11.3 — JSON parsing
- fmt — String formatting

---

## License

MIT. See [LICENSE](LICENSE).