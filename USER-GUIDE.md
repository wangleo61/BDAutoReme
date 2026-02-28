# BD SCA Auto Remediation - User Guide

## 🚀 Overview

The BD SCA Auto Remediation tool integrates Black Duck SCA with the National Vulnerability Database (NVD) to automatically validate CVE vulnerabilities, assess Linux kernel relevance, and update vulnerability status based on analysis results.

## 📋 Table of Contents

1. [Quick Start](#quick-start)
2. [Installation & Setup](#installation--setup)
3. [Basic Commands](#basic-commands)
4. [Advanced Filtering](#advanced-filtering)
5. [Understanding Reports](#understanding-reports)
6. [Use Cases & Examples](#use-cases--examples)
7. [Troubleshooting](#troubleshooting)
8. [FAQ](#faq)

## 🚀 Quick Start

### Prerequisites
- Node.js 14+ installed
- Access to Black Duck SCA server
- Valid Black Duck API token

### Basic Usage
```bash
# Test connection
npm run start -- test

# Process 10 CVEs with NVD validation
npm run start -- nvd-process -p "ProjectName" -v "VersionName" -l 10

# Process high-severity CVEs only
npm run start -- nvd-process -p "ProjectName" -v "VersionName" -l 20 \
  --severity CRITICAL,HIGH --cve-only
```

## 🔧 Installation & Setup

### 1. Environment Configuration

Create a `.env` file in the project root:

```env
BLACKDUCK_URL=https://your-blackduck-server.com
BLACKDUCK_TOKEN=your-api-token-here
```

### 2. Install Dependencies

```bash
npm install
```

### 3. Test Connection

```bash
npm run start -- test
```

Expected output:
```
🔍 Testing Black Duck connection...
✓ Authentication successful
✓ Found X projects
```

## 📚 Basic Commands

### Test Connection
```bash
npm run start -- test
```
Verifies connectivity to Black Duck SCA server.

### Export Vulnerabilities
```bash
# Export all vulnerability data to CSV
npm run start -- export -p "ProjectName" -v "VersionName"

# Export summary only
npm run start -- export -p "ProjectName" -v "VersionName" --summary

# Export with Linux Kernel 5.15 analysis
npm run start -- export -p "ProjectName" -v "VersionName" --analysis
```

### NVD Integration Process
```bash
npm run start -- nvd-process -p "ProjectName" -v "VersionName" -l 10
```

**Parameters:**
- `-p, --project`: Black Duck project name (required)
- `-v, --version`: Project version name (optional, uses latest if not specified)
- `-l, --limit`: Maximum number of CVEs to process (default: 10)

## 🔍 Advanced Filtering

The NVD integration supports comprehensive filtering to focus on specific vulnerabilities:

### Severity Filtering
```bash
# Process only critical vulnerabilities
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --severity CRITICAL

# Process critical and high severity
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --severity CRITICAL,HIGH
```

### CVSS Score Filtering
```bash
# Process vulnerabilities with CVSS 8.0 or higher
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --cvss-min 8.0

# Process vulnerabilities in CVSS range 7.0-9.0
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --cvss-min 7.0 --cvss-max 9.0
```

### CVE Pattern Filtering
```bash
# Process only 2023-2024 CVEs
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --cve-pattern "CVE-202[3-4].*"

# Process specific CVE series
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --cve-pattern "CVE-2023-4.*"
```

### Source Filtering
```bash
# Process only NVD-sourced vulnerabilities
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --source NVD

# Process NVD and exclude BDSA
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --source NVD --cve-only
```

### Component Filtering
```bash
# Focus on Linux kernel components
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --component-pattern ".*linux.*kernel.*"

# Focus on specific library
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --component-pattern ".*openssl.*"
```

### Remediation Status Filtering
```bash
# Process only ignored vulnerabilities
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --remediation-status IGNORED

# Process new and needs review vulnerabilities
npm run start -- nvd-process -p "MyProject" -v "1.0.0" \
  --remediation-status NEW,NEEDS_REVIEW
```

### Complex Multi-Filter Examples
```bash
# Security team priority review
npm run start -- nvd-process -p "MyProject" -v "1.0.0" -l 50 \
  --severity CRITICAL,HIGH \
  --cvss-min 8.0 \
  --source NVD \
  --cve-only

# Recent high-impact threats
npm run start -- nvd-process -p "MyProject" -v "1.0.0" -l 30 \
  --cve-pattern "CVE-2024.*" \
  --severity CRITICAL \
  --cvss-min 9.0

# Linux kernel vulnerability audit
npm run start -- nvd-process -p "MyProject" -v "1.0.0" -l 25 \
  --component-pattern ".*linux.*kernel.*" \
  --severity HIGH,CRITICAL \
  --remediation-status NEW
```

## 📊 Understanding Reports

The system generates comprehensive reports in the `reports/` directory:

### JSON Report Format
```json
{
  "projectName": "EleutherAI/pile",
  "versionName": "pythia-70m",
  "processedAt": "2026-02-28T15:12:48.264Z",
  "summary": {
    "totalVulnerabilities": 5,
    "nvdFound": 5,
    "linuxRelevant": 5,
    "markedIgnore": 0,
    "bdUpdatesSuccessful": 0,
    "bdUpdatesFailed": 0
  },
  "vulnerabilities": [...],
  "nvdResults": [...],
  "analysisResults": [...],
  "updateResults": [...]
}
```

### CSV Report Columns

| Column | Description | Example |
|--------|-------------|---------|
| **CVE-ID** | Vulnerability identifier | CVE-2021-3773 |
| **NVD URL** | Direct NVD link | https://nvd.nist.gov/vuln/detail/CVE-2021-3773 |
| **NVD Found** | Found in NVD database | 是/否 |
| **Description** | Vulnerability description | "A flaw in netfilter..." |
| **Linux Relevant** | Linux kernel relevance | 是/否 |
| **Relevance Reason** | Analysis reason | Linux Kernel漏洞 |
| **CPE Count** | Total CPE entries | 9 |
| **Linux CPE Count** | Linux-specific CPEs | 5 |
| **Should Ignore** | Mark for ignore | 是/否 |
| **BD Update Status** | Update result | 成功/失败/无需更新 |
| **CVSS V3 Score** | CVSS v3 base score | 9.8 |
| **CVSS V2 Score** | CVSS v2 base score | 7.5 |
| **Analysis Time** | Processing timestamp | 2026-02-28T15:12:48.264Z |

### Report Interpretation

**Linux Relevance Analysis:**
- ✅ **Linux Kernel漏洞**: Direct Linux kernel vulnerability
- ✅ **Linux相关漏洞**: Linux-related but not kernel-specific
- ❌ **非Linux漏洞**: Non-Linux vulnerability (marked for ignore)
- ❌ **无CPE数据**: No CPE data available (often rejected CVEs)

**BD Update Status:**
- **成功**: Successfully updated BD SCA status
- **失败**: Failed to update (check logs)
- **无需更新**: No update required (Linux-relevant)

## 🎯 Use Cases & Examples

### 1. Security Team Priority Review

**Scenario**: Review only the most critical vulnerabilities

```bash
npm run start -- nvd-process -p "ProductionApp" -v "v2.1.0" -l 25 \
  --severity CRITICAL \
  --cvss-min 9.0 \
  --source NVD \
  --cve-only
```

**Result**: Focuses on critical CVEs with CVSS 9.0+ from NVD

### 2. Compliance Audit

**Scenario**: Comprehensive review for compliance reporting

```bash
npm run start -- nvd-process -p "ComplianceApp" -v "release-1.0" -l 100 \
  --cvss-min 7.0 \
  --cve-only
```

**Result**: Reviews all CVEs above CVSS 7.0 threshold

### 3. Linux Kernel Security Audit

**Scenario**: Focus specifically on Linux kernel vulnerabilities

```bash
npm run start -- nvd-process -p "EmbeddedSystem" -v "v3.2" -l 50 \
  --component-pattern ".*linux.*kernel.*" \
  --severity HIGH,CRITICAL
```

**Result**: Analyzes Linux kernel components only

### 4. Recent Threat Analysis

**Scenario**: Assess impact of recent vulnerabilities

```bash
npm run start -- nvd-process -p "WebApp" -v "main" -l 30 \
  --cve-pattern "CVE-2024.*" \
  --severity CRITICAL,HIGH \
  --cvss-min 8.0
```

**Result**: Reviews recent high-impact vulnerabilities

### 5. CI/CD Integration

**Scenario**: Automated security check in pipeline

```bash
#!/bin/bash
# In your CI/CD pipeline
npm run start -- nvd-process -p "$PROJECT_NAME" -v "$BUILD_VERSION" -l 20 \
  --severity CRITICAL \
  --cvss-min 8.5 \
  --remediation-status NEW

# Check exit code for pipeline decision
if [ $? -ne 0 ]; then
  echo "Critical vulnerabilities found, failing build"
  exit 1
fi
```

## 🔧 Troubleshooting

### Common Issues

#### 1. Authentication Failures
```
❌ Error: 401 Unauthorized
```

**Solutions:**
- Verify `BLACKDUCK_TOKEN` in `.env` file
- Check token permissions in Black Duck
- Ensure token hasn't expired

#### 2. Project Not Found
```
❌ Error: Project 'ProjectName' not found
```

**Solutions:**
- Check exact project name in Black Duck
- Use quotes around project names with spaces
- Verify access permissions to the project

#### 3. No Vulnerabilities Found
```
⚠️ No vulnerabilities match the filtering criteria
```

**Solutions:**
- Relax filter criteria (e.g., increase CVSS range)
- Check if project actually has vulnerabilities
- Try without `--cve-only` filter

#### 4. NVD API Rate Limiting
```
⚠️ Rate limited by NVD API, waiting...
```

**Solutions:**
- System automatically retries with delays
- Reduce batch size with `-l` parameter
- Process during off-peak hours

#### 5. Memory Issues with Large Projects
```
JavaScript heap out of memory
```

**Solutions:**
- Use more restrictive filtering
- Reduce `-l` limit parameter
- Process in smaller batches

### Debug Mode

For detailed debugging, set environment variable:
```bash
DEBUG=bd-sca-remediation npm run start -- nvd-process -p "Project" -v "Version"
```

### Log Files

Check logs in:
- Console output for real-time progress
- `reports/` directory for detailed results
- Error messages include specific failure reasons

## ❓ FAQ

### Q: How long does processing take?
**A:** Processing time depends on:
- Number of CVEs (1-2 seconds each for NVD calls)
- Filter effectiveness (fewer matches = faster)
- Network latency to NVD API

**Examples:**
- 10 CVEs: ~30 seconds
- 50 CVEs: ~2-3 minutes
- 100 CVEs: ~5-8 minutes

### Q: What happens to non-Linux vulnerabilities?
**A:** Non-Linux vulnerabilities are:
1. Identified through CPE analysis
2. Marked with "Should Ignore" = 是
3. Updated to "IGNORED" status in Black Duck SCA
4. Documented in reports with reasoning

### Q: Can I undo BD SCA status changes?
**A:** Yes:
- Manual: Change status back in Black Duck UI
- Automated: Re-run without filters to reassess
- All changes are logged in reports for audit trail

### Q: How accurate is Linux relevance detection?
**A:** Very accurate through multi-layer analysis:
- Direct Linux kernel CPE matching
- Component name pattern analysis
- Description keyword detection
- Distribution-specific CPE recognition

### Q: Can I customize the analysis logic?
**A:** Yes, modify files:
- `src/reporting/vulnerabilityAnalyzer.js` - Analysis logic
- `src/nvd/nvdClient.js` - NVD integration
- `src/nvd/nvdIntegration.js` - Overall workflow

### Q: What if NVD API is unavailable?
**A:** System handles gracefully:
- Retry logic with exponential backoff
- Fallback to available vulnerability data
- Clear error reporting and logging
- Partial results still saved

### Q: How do I process very large projects?
**A:** Use strategic filtering:
```bash
# Process in phases by severity
npm run start -- nvd-process -p "LargeProject" -v "v1.0" -l 50 --severity CRITICAL
npm run start -- nvd-process -p "LargeProject" -v "v1.0" -l 100 --severity HIGH
npm run start -- nvd-process -p "LargeProject" -v "v1.0" -l 200 --severity MEDIUM
```

### Q: Can I run this in parallel?
**A:** Not recommended due to:
- NVD API rate limits (shared across requests)
- Black Duck API quotas
- Potential data conflicts

Instead, use filtering to focus on priority vulnerabilities.

### Q: What reports are generated?
**A:** Two main report types:
1. **JSON Report**: Complete analysis data, programmatically consumable
2. **CSV Report**: Tabular format for Excel, human-readable

Both saved to `reports/` directory with timestamps.

## 📞 Support

- **Issues**: Report bugs at project repository
- **Documentation**: This user guide and inline code comments
- **Configuration**: Check `.env` file and Black Duck settings

For additional support, consult the technical documentation in the codebase.