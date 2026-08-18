# GG | String Forensics

A web-based digital forensics and static analysis platform built with Flask for analyzing binary files, extracting strings, identifying suspicious indicators, scanning YARA rules, calculating entropy, and generating forensic analysis reports.

## Overview

GG | String Forensics is a lightweight forensic analysis platform designed to help investigators and security researchers perform initial static analysis of suspicious files without executing them.

The application provides a centralized interface for uploading evidence, extracting useful artifacts, identifying potentially suspicious indicators, performing YARA-based detection, analyzing file entropy, calculating a heuristic risk score, and maintaining forensic analysis reports.

The project focuses on safe static analysis and does not require execution of the analyzed file.

## Features

### Static String Extraction

- ASCII string extraction
- Unicode string extraction
- Configurable minimum string length
- String filtering
- String statistics and analysis

### IOC Detection

The application detects potentially useful indicators such as:

- IP addresses
- URLs
- Email addresses
- File paths
- Suspicious keywords
- Configurable patterns

### YARA Scanning

- Integrated YARA rule scanning
- Custom `.yar` rules
- Multiple rule support
- Detection results displayed through the analysis interface

### Entropy Analysis

Calculates file entropy to help identify characteristics commonly associated with:

- Packed files
- Compressed data
- Encrypted data
- Obfuscated content

Entropy results are incorporated into the overall forensic analysis.

### Heuristic Risk Analysis

The application generates a heuristic risk assessment based on findings such as:

- Suspicious strings
- Detected IOCs
- YARA matches
- Entropy characteristics
- Other configurable indicators

The resulting score provides an initial indication of whether the analyzed file requires further investigation.

### Forensic Reports

Analysis results can be automatically persisted as JSON reports.

Reports can be:

- Generated automatically
- Viewed through the web interface
- Reviewed through the reports dashboard
- Used for further analysis

### Configurable Settings

The application provides configurable analysis settings for:

- String extraction
- YARA scanning
- Risk analysis
- ASCII extraction
- Unicode extraction
- IOC detection
- Entropy analysis
- Automatic report generation
- Maximum upload size
- Minimum string length

### Authentication

The application includes an authentication flow with:

- Login page
- Session-based authentication
- Protected application routes
- Logout functionality
- Password hashing

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Web application framework |
| HTML5 | Frontend structure |
| CSS3 | User interface styling |
| JavaScript | Frontend interactions |
| YARA | Signature-based detection |
| JSON | Configuration and report storage |
| Pytest | Automated testing |
| Git | Version control |

## Project Structure

```text
GG-String-Forensics/
|
|-- app.py
|-- settings.json
|-- requirements.txt
|-- README.md
|
|-- backend/
|   |-- __init__.py
|   |-- extractors.py
|   |-- logger.py
|   |-- main.py
|   |-- report.py
|   |-- utils.py
|   `-- yara_integration.py
|
|-- frontend/
|   |-- static/
|   |   |-- js/
|   |   |   `-- app.js
|   |   `-- style.css
|   |
|   `-- templates/
|       |-- base.html
|       |-- dashboard.html
|       |-- index.html
|       |-- login.html
|       |-- profile.html
|       |-- reports.html
|       |-- results.html
|       |-- settings.html
|       `-- yara_rules.html
|
|-- rules/
|   |-- patterns.json
|   |-- rules.yar
|   `-- suspicious_password.yar
|
`-- tests/
    |-- test_app.py
    |-- test_extractors.py
    |-- test_report.py
    |-- test_utils.py
    `-- test_yara.py