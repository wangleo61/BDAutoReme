# BD SCA Auto Remediation - Quick Reference

## 🚀 Essential Commands

### Basic Usage
```bash
# Test connection
npm run start -- test

# Basic NVD processing (10 CVEs)
npm run start -- nvd-process -p "ProjectName" -v "VersionName"

# Process with limit
npm run start -- nvd-process -p "ProjectName" -v "VersionName" -l 25
```

## 🔍 Filtering Options

| Filter | Option | Example | Description |
|--------|--------|---------|-------------|
| **Severity** | `--severity` | `--severity CRITICAL,HIGH` | Filter by severity levels |
| **CVSS Score** | `--cvss-min` `--cvss-max` | `--cvss-min 8.0 --cvss-max 10.0` | CVSS score range |
| **CVE Pattern** | `--cve-pattern` | `--cve-pattern "CVE-202[3-4].*"` | Regex pattern for CVE IDs |
| **Source** | `--source` | `--source NVD,BDSA` | Vulnerability source |
| **Component** | `--component-pattern` | `--component-pattern ".*linux.*"` | Component name regex |
| **Version** | `--version-pattern` | `--version-pattern "5\\.*"` | Version pattern regex |
| **Status** | `--remediation-status` | `--remediation-status NEW,IGNORED` | Remediation status |
| **CVE Only** | `--cve-only` | `--cve-only` | Exclude BDSA vulnerabilities |

## 📋 Common Use Cases

### Security Team Priority
```bash
npm run start -- nvd-process -p "MyProject" -v "1.0.0" -l 25 \
  --severity CRITICAL,HIGH --cvss-min 8.0 --cve-only
```

### Recent Threats (2024)
```bash
npm run start -- nvd-process -p "MyProject" -v "1.0.0" -l 30 \
  --cve-pattern "CVE-2024.*" --severity CRITICAL
```

### Linux Kernel Focus
```bash
npm run start -- nvd-process -p "MyProject" -v "1.0.0" -l 20 \
  --component-pattern ".*linux.*kernel.*" --severity HIGH,CRITICAL
```

### Compliance Review
```bash
npm run start -- nvd-process -p "MyProject" -v "1.0.0" -l 100 \
  --cvss-min 7.0 --source NVD --cve-only
```

## 📊 Report Outputs

### Files Generated
- `reports/nvd-integration-TIMESTAMP.json` - Complete analysis data
- `reports/nvd-integration-TIMESTAMP.csv` - Excel-compatible format

### Key CSV Columns
- **CVE-ID**: Vulnerability identifier
- **Linux Relevant**: 是/否 (Yes/No)
- **Should Ignore**: Mark for BD status update
- **CVSS V3 Score**: Risk score
- **Relevance Reason**: Analysis explanation

## ⚠️ Important Notes

### Performance
- **Processing time**: ~2 seconds per CVE
- **Recommended limits**: 10-50 CVEs per run
- **Large projects**: Use filtering to focus

### Rate Limits
- **NVD API**: Built-in delays (1-2 seconds)
- **Black Duck**: Automatic throttling
- **Parallel runs**: Not recommended

### Filtering Tips
1. **Start broad**: Use severity filtering first
2. **Narrow down**: Add CVSS and pattern filters
3. **Test small**: Start with `-l 5` to verify filters
4. **Combine wisely**: Multiple filters are AND operations

## 🔧 Troubleshooting

### Authentication
```bash
# Check .env file has:
BLACKDUCK_URL=https://your-server.com
BLACKDUCK_TOKEN=your-token
```

### No Results
- Check project name spelling
- Try without `--cve-only`
- Relax CVSS limits
- Verify project has vulnerabilities

### Memory Issues
- Reduce `-l` limit
- Use more restrictive filters
- Process in smaller batches

## 📞 Quick Help

```bash
# Show all command options
npm run start -- nvd-process --help

# Test connection
npm run start -- test

# Basic export (no NVD processing)
npm run start -- export -p "ProjectName" -v "VersionName"
```

## 🎯 Filter Examples by Scenario

### **Development Team**
```bash
# Focus on fixable issues
--severity HIGH,CRITICAL --remediation-status NEW
```

### **Security Team**
```bash
# Critical issues only
--severity CRITICAL --cvss-min 9.0 --source NVD
```

### **Compliance Team**
```bash
# All documented CVEs above threshold
--cvss-min 7.0 --cve-only --source NVD
```

### **DevOps Team**
```bash
# Recent threats in CI/CD
--cve-pattern "CVE-2024.*" --severity CRITICAL,HIGH
```

---

💡 **Pro Tip**: Start with basic commands and gradually add filters. Use `-l 5` for testing new filter combinations before processing larger datasets.