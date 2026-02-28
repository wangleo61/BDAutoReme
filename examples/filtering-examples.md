# NVD Integration Filtering Examples

This document provides practical examples of using the filtering capabilities in the NVD integration system.

## Basic Usage

```bash
# Process 10 CVEs with NVD integration
npm run start -- nvd-process -p "EleutherAI/pile" -v "pythia-70m" -l 10
```

## Filtering Examples

### 1. High Severity Vulnerabilities Only
```bash
# Process only CRITICAL and HIGH severity vulnerabilities
npm run start -- nvd-process -p "EleutherAI/pile" -v "pythia-70m" -l 10 \
  --severity CRITICAL,HIGH
```

### 2. High CVSS Score Vulnerabilities
```bash
# Process vulnerabilities with CVSS score 8.0 or higher
npm run start -- nvd-process -p "EleutherAI/pile" -v "pythia-70m" -l 10 \
  --cvss-min 8.0
```

### 3. Recent CVEs Only
```bash
# Process only CVEs from 2022-2024
npm run start -- nvd-process -p "EleutherAI/pile" -v "pythia-70m" -l 10 \
  --cve-pattern "CVE-202[2-4].*"
```

### 4. CVE-Only (No BDSA)
```bash
# Process only CVE vulnerabilities, exclude BDSA and other sources
npm run start -- nvd-process -p "EleutherAI/pile" -v "pythia-70m" -l 10 \
  --cve-only
```

### 5. Specific Source Filter
```bash
# Process only NVD-sourced vulnerabilities
npm run start -- nvd-process -p "EleutherAI/pile" -v "pythia-70m" -l 10 \
  --source NVD --cve-only
```

### 6. Component Pattern Filtering
```bash
# Process vulnerabilities from Linux kernel components
npm run start -- nvd-process -p "EleutherAI/pile" -v "pythia-70m" -l 10 \
  --component-pattern ".*linux.*|.*kernel.*"
```

### 7. CVSS Range Filtering
```bash
# Process vulnerabilities with CVSS score between 7.0 and 9.0
npm run start -- nvd-process -p "EleutherAI/pile" -v "pythia-70m" -l 10 \
  --cvss-min 7.0 --cvss-max 9.0
```

### 8. Remediation Status Filtering
```bash
# Process only vulnerabilities that are currently IGNORED
npm run start -- nvd-process -p "EleutherAI/pile" -v "pythia-70m" -l 10 \
  --remediation-status IGNORED
```

### 9. Complex Multi-Filter Example
```bash
# Process high-severity, recent CVEs with high CVSS scores
npm run start -- nvd-process -p "EleutherAI/pile" -v "pythia-70m" -l 20 \
  --severity CRITICAL,HIGH \
  --cve-pattern "CVE-202[2-4].*" \
  --cvss-min 8.0 \
  --source NVD \
  --cve-only
```

## Filter Options Reference

| Option | Description | Example |
|--------|-------------|---------|
| `--severity` | Filter by severity level | `CRITICAL,HIGH,MEDIUM,LOW` |
| `--cvss-min` | Minimum CVSS score | `7.0` |
| `--cvss-max` | Maximum CVSS score | `9.0` |
| `--cve-pattern` | CVE ID regex pattern | `CVE-202[1-4].*` |
| `--source` | Filter by vulnerability source | `NVD,BDSA` |
| `--component-pattern` | Component name regex | `.*linux.*` |
| `--version-pattern` | Version regex pattern | `5\\..*` |
| `--remediation-status` | Filter by remediation status | `IGNORED,NEW,NEEDS_REVIEW` |
| `--cve-only` | Include only CVE IDs (no BDSA) | *flag* |

## Use Cases

### Security Team Workflows

1. **Critical Vulnerability Review**
   ```bash
   npm run start -- nvd-process -p "MyProject" -v "1.0.0" -l 50 \
     --severity CRITICAL --cvss-min 9.0
   ```

2. **Recent Threat Analysis**
   ```bash
   npm run start -- nvd-process -p "MyProject" -v "1.0.0" -l 30 \
     --cve-pattern "CVE-2024.*" --source NVD
   ```

3. **Linux Kernel Focus**
   ```bash
   npm run start -- nvd-process -p "MyProject" -v "1.0.0" -l 25 \
     --component-pattern ".*linux.*kernel.*" --severity HIGH,CRITICAL
   ```

### DevOps Integration

1. **CI/CD Pipeline Check**
   ```bash
   # Check for new high-severity issues
   npm run start -- nvd-process -p "$PROJECT_NAME" -v "$VERSION" -l 100 \
     --severity CRITICAL,HIGH --remediation-status NEW
   ```

2. **Compliance Review**
   ```bash
   # Review all CVEs above CVSS 7.0
   npm run start -- nvd-process -p "$PROJECT_NAME" -v "$VERSION" -l 200 \
     --cvss-min 7.0 --cve-only
   ```

## Output

All commands generate two files in the `reports/` directory:
- **JSON Report**: `nvd-integration-TIMESTAMP.json` - Complete analysis data
- **CSV Report**: `nvd-integration-TIMESTAMP.csv` - Tabular format for Excel

The CSV contains columns matching the specification:
- CVE-ID, NVD URL, NVD Found, Description
- Linux Relevant, Relevance Reason, CPE Count, Linux CPE Count
- Should Ignore, BD Update Status, CVSS Scores, Analysis Time

## Performance Notes

- Each CVE requires 1-2 seconds for NVD API calls (rate limiting)
- Large datasets (100+ CVEs) may take 5-10 minutes to process
- Filtering reduces processing time by eliminating non-matching vulnerabilities
- Use `--limit` to control processing time for large projects