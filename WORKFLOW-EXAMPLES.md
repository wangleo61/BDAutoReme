# BD SCA Auto Remediation - Workflow Examples

## 🎯 Real-World Workflows

This guide provides step-by-step workflows for common security analysis scenarios using the BD SCA Auto Remediation tool.

## 🔒 Workflow 1: Security Team Weekly Review

### Objective
Weekly review of critical and high-severity vulnerabilities for production applications.

### Step-by-Step Process

#### 1. Initial Assessment
```bash
# Get overview of critical issues
npm run start -- export -p "ProductionApp" -v "v2.1.0" --summary
```

#### 2. Focus on Critical CVEs
```bash
# Process critical vulnerabilities first
npm run start -- nvd-process -p "ProductionApp" -v "v2.1.0" -l 20 \
  --severity CRITICAL \
  --cvss-min 9.0 \
  --cve-only
```

#### 3. Review High-Severity Issues
```bash
# Process high-severity vulnerabilities
npm run start -- nvd-process -p "ProductionApp" -v "v2.1.0" -l 50 \
  --severity HIGH \
  --cvss-min 7.5 \
  --cve-only
```

#### 4. Generate Executive Report
- Open generated CSV files
- Create summary dashboard
- Highlight Linux-relevant vulnerabilities requiring attention

### Expected Results
- Critical issues: Immediate action required
- High-severity: Schedule for next sprint
- Non-Linux issues: Automatically marked as ignored

---

## 📊 Workflow 2: Compliance Audit Preparation

### Objective
Prepare comprehensive vulnerability assessment for compliance audit (SOC2, ISO27001, etc.).

### Step-by-Step Process

#### 1. Complete Vulnerability Export
```bash
# Export all vulnerability data for audit trail
npm run start -- export -p "AuditApp" -v "release-2023.1" --analysis
```

#### 2. Focus on Documented CVEs
```bash
# Process all CVEs above compliance threshold (typically 7.0)
npm run start -- nvd-process -p "AuditApp" -v "release-2023.1" -l 200 \
  --cvss-min 7.0 \
  --source NVD \
  --cve-only
```

#### 3. Recent Threat Assessment
```bash
# Check for recent vulnerabilities (last 2 years)
npm run start -- nvd-process -p "AuditApp" -v "release-2023.1" -l 100 \
  --cve-pattern "CVE-202[2-4].*" \
  --cvss-min 6.0 \
  --source NVD
```

#### 4. Generate Compliance Report
- Consolidate all CSV outputs
- Document remediation status for each finding
- Prepare executive summary with risk ratings

### Compliance Documentation
Include:
- Total vulnerabilities assessed
- Risk distribution (Critical/High/Medium/Low)
- Remediation timeline
- Non-applicable vulnerabilities (non-Linux) with justification

---

## 🚨 Workflow 3: Incident Response - New CVE Assessment

### Objective
Rapid assessment of newly disclosed CVE affecting your technology stack.

### Step-by-Step Process

#### 1. Immediate Assessment
```bash
# Check for specific CVE in your environment
npm run start -- nvd-process -p "ProductionApp" -v "current" -l 10 \
  --cve-pattern "CVE-2024-XXXXX" \
  --severity CRITICAL,HIGH
```

#### 2. Technology Stack Review
```bash
# Assess impact on specific components (e.g., OpenSSL)
npm run start -- nvd-process -p "ProductionApp" -v "current" -l 50 \
  --component-pattern ".*openssl.*" \
  --severity CRITICAL,HIGH \
  --cve-pattern "CVE-2024.*"
```

#### 3. Cross-Project Impact
```bash
# Check multiple projects for same vulnerability
for project in "WebApp" "API" "MobileApp"; do
  npm run start -- nvd-process -p "$project" -v "latest" -l 20 \
    --cve-pattern "CVE-2024-XXXXX"
done
```

#### 4. Generate Impact Report
- Identify affected systems
- Assess business impact
- Plan remediation priority

### Response Timeline
- **Hour 1**: Initial assessment complete
- **Hour 4**: Full impact analysis
- **Hour 8**: Remediation plan
- **Day 1**: Begin remediation deployment

---

## 🏗️ Workflow 4: CI/CD Integration

### Objective
Integrate vulnerability scanning into continuous integration pipeline.

### CI/CD Script Example
```bash
#!/bin/bash
# ci-security-scan.sh

PROJECT_NAME=$1
BUILD_VERSION=$2
SEVERITY_THRESHOLD=${3:-"HIGH"}

echo "🔍 Starting security scan for $PROJECT_NAME:$BUILD_VERSION"

# Scan for critical/high vulnerabilities
npm run start -- nvd-process \
  -p "$PROJECT_NAME" \
  -v "$BUILD_VERSION" \
  -l 100 \
  --severity CRITICAL,$SEVERITY_THRESHOLD \
  --cvss-min 7.0 \
  --remediation-status NEW

# Check exit code
if [ $? -ne 0 ]; then
  echo "❌ Security scan failed - critical vulnerabilities found"
  echo "📋 Check reports/ directory for details"
  exit 1
fi

echo "✅ Security scan passed"
```

### Jenkins Pipeline Integration
```groovy
pipeline {
    agent any
    stages {
        stage('Security Scan') {
            steps {
                script {
                    sh """
                        npm run start -- nvd-process \
                          -p "${env.JOB_NAME}" \
                          -v "${env.BUILD_NUMBER}" \
                          -l 50 \
                          --severity CRITICAL,HIGH \
                          --remediation-status NEW
                    """
                }
                publishHTML([
                    allowMissing: false,
                    alwaysLinkToLastBuild: true,
                    keepAll: true,
                    reportDir: 'reports',
                    reportFiles: '*.csv',
                    reportName: 'Vulnerability Report'
                ])
            }
        }
    }
}
```

---

## 🐧 Workflow 5: Linux Kernel Security Audit

### Objective
Comprehensive security assessment focused specifically on Linux kernel vulnerabilities.

### Step-by-Step Process

#### 1. Linux Component Discovery
```bash
# Identify Linux kernel components
npm run start -- export -p "EmbeddedSystem" -v "v1.2.3" --analysis
```

#### 2. Kernel Vulnerability Assessment
```bash
# Focus on Linux kernel vulnerabilities
npm run start -- nvd-process -p "EmbeddedSystem" -v "v1.2.3" -l 100 \
  --component-pattern ".*linux.*kernel.*" \
  --severity CRITICAL,HIGH,MEDIUM
```

#### 3. Version-Specific Analysis
```bash
# Check vulnerabilities affecting specific kernel versions
npm run start -- nvd-process -p "EmbeddedSystem" -v "v1.2.3" -l 50 \
  --component-pattern ".*linux.*kernel.*" \
  --version-pattern "5\\.[0-9]+\\.*" \
  --severity HIGH,CRITICAL
```

#### 4. Historical Analysis
```bash
# Review kernel vulnerabilities from last 3 years
npm run start -- nvd-process -p "EmbeddedSystem" -v "v1.2.3" -l 200 \
  --cve-pattern "CVE-202[2-4].*" \
  --component-pattern ".*linux.*kernel.*"
```

### Linux Kernel Report Analysis
Focus on:
- **Direct kernel CVEs**: Highest priority
- **Distribution patches**: Check if applied
- **Version ranges**: Confirm affected versions
- **Subsystem impact**: Network, filesystem, drivers

---

## 📈 Workflow 6: Trend Analysis & Reporting

### Objective
Generate trending reports to understand vulnerability landscape evolution.

### Monthly Analysis Process

#### 1. Current Month Assessment
```bash
# Current month's critical issues
npm run start -- nvd-process -p "MainApp" -v "production" -l 50 \
  --cve-pattern "CVE-2024-0[1-9].*" \
  --severity CRITICAL,HIGH
```

#### 2. Quarterly Comparison
```bash
# Q1 2024 comparison
npm run start -- nvd-process -p "MainApp" -v "production" -l 100 \
  --cve-pattern "CVE-2024-(0[1-3]|1[0-2]).*" \
  --cvss-min 7.0
```

#### 3. Year-over-Year Analysis
```bash
# Compare 2023 vs 2024
for year in 2023 2024; do
  npm run start -- nvd-process -p "MainApp" -v "production" -l 200 \
    --cve-pattern "CVE-$year.*" \
    --severity HIGH,CRITICAL > "analysis-$year.log"
done
```

#### 4. Technology Stack Trends
```bash
# Track specific technology vulnerabilities
npm run start -- nvd-process -p "MainApp" -v "production" -l 100 \
  --component-pattern ".*(apache|nginx|openssl|node|python).*" \
  --cve-pattern "CVE-2024.*"
```

---

## 🔄 Workflow 7: Remediation Tracking

### Objective
Track progress of vulnerability remediation efforts over time.

### Remediation Tracking Process

#### 1. Baseline Assessment
```bash
# Initial state assessment
npm run start -- nvd-process -p "TrackingApp" -v "v1.0" -l 200 \
  --severity CRITICAL,HIGH \
  --remediation-status NEW,NEEDS_REVIEW > baseline.log
```

#### 2. Weekly Progress Check
```bash
# Check remaining open vulnerabilities
npm run start -- nvd-process -p "TrackingApp" -v "v1.1" -l 200 \
  --severity CRITICAL,HIGH \
  --remediation-status NEW,NEEDS_REVIEW > week1.log
```

#### 3. Remediation Verification
```bash
# Verify resolved vulnerabilities
npm run start -- nvd-process -p "TrackingApp" -v "v1.1" -l 100 \
  --remediation-status PATCHED,MITIGATED > remediated.log
```

#### 4. Generate Progress Report
```bash
# Compare before/after states
npm run start -- nvd-process -p "TrackingApp" -v "v1.1" -l 500 \
  --cvss-min 6.0 > final-assessment.log
```

### Tracking Metrics
- **Total vulnerabilities**: Trend over time
- **Remediation rate**: Resolved per week/month
- **Time to fix**: Average resolution time
- **Risk reduction**: CVSS score improvements

---

## 💡 Best Practices

### 1. Filter Strategy
- **Start broad**: Use severity filters first
- **Narrow progressively**: Add specific patterns
- **Test limits**: Use small `-l` values initially
- **Iterate quickly**: Refine filters based on results

### 2. Processing Efficiency
- **Batch processing**: Group related assessments
- **Off-peak timing**: Run during low-traffic periods
- **Resource monitoring**: Watch memory usage on large datasets
- **Parallel projects**: Process different projects separately

### 3. Report Management
- **Consistent naming**: Use project-version-date format
- **Archive regularly**: Move old reports to archive folder
- **Compare trends**: Keep baseline reports for comparison
- **Share summaries**: Create executive dashboards from CSV data

### 4. Team Collaboration
- **Standardize workflows**: Use consistent filter patterns
- **Document decisions**: Capture rationale for ignored vulnerabilities
- **Schedule regular**: Set up automated weekly/monthly scans
- **Cross-reference**: Validate findings across multiple sources

These workflows provide proven approaches for different organizational needs. Adapt the commands and parameters based on your specific environment and requirements.