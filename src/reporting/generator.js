const fs = require('fs').promises;
const path = require('path');
const CSVGenerator = require('./csvGenerator');

class ReportGenerator {
  constructor() {
    this.reportsDir = path.join(process.cwd(), 'reports');
    this.csvGenerator = new CSVGenerator();
  }

  async generate(plan, vulnerabilities) {
    await this.ensureReportsDir();

    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const reportFile = path.join(this.reportsDir, `remediation-report-${timestamp}.json`);
    const htmlReportFile = path.join(this.reportsDir, `remediation-report-${timestamp}.html`);

    // Generate JSON report
    const report = {
      timestamp: new Date().toISOString(),
      summary: plan.summary,
      remediations: plan.remediations,
      metadata: {
        totalVulnerabilities: vulnerabilities.length,
        remediationStrategies: this.getStrategyDistribution(plan.remediations),
        severityDistribution: plan.summary
      }
    };

    await fs.writeFile(reportFile, JSON.stringify(report, null, 2));

    // Generate HTML report
    const htmlContent = this.generateHtmlReport(report);
    await fs.writeFile(htmlReportFile, htmlContent);

    // Generate CSV reports
    const csvResult = await this.csvGenerator.generateCSV(vulnerabilities);
    const csvSummaryResult = await this.csvGenerator.generateSummaryCSV(vulnerabilities);

    console.log(`📊 Reports generated:`);
    console.log(`  JSON: ${reportFile}`);
    console.log(`  HTML: ${htmlReportFile}`);
    console.log(`  CSV: ${csvResult.filename}`);
    console.log(`  CSV Summary: ${csvSummaryResult.filename}`);

    return {
      jsonReport: reportFile,
      htmlReport: htmlReportFile,
      csvReport: csvResult.filepath,
      csvSummaryReport: csvSummaryResult.filepath,
      csvStats: csvResult
    };
  }

  async ensureReportsDir() {
    try {
      await fs.mkdir(this.reportsDir, { recursive: true });
    } catch (error) {
      if (error.code !== 'EEXIST') {
        throw error;
      }
    }
  }

  getStrategyDistribution(remediations) {
    const distribution = {};
    remediations.forEach(remediation => {
      const strategy = remediation.strategy;
      distribution[strategy] = (distribution[strategy] || 0) + 1;
    });
    return distribution;
  }

  generateHtmlReport(report) {
    return `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>BD SCA Remediation Report</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        .header {
            border-bottom: 2px solid #007acc;
            padding-bottom: 20px;
            margin-bottom: 30px;
        }
        .summary {
            display: flex;
            justify-content: space-around;
            margin-bottom: 30px;
        }
        .summary-card {
            text-align: center;
            padding: 20px;
            border-radius: 8px;
            color: white;
        }
        .critical { background-color: #dc3545; }
        .high { background-color: #fd7e14; }
        .medium { background-color: #ffc107; color: #000; }
        .low { background-color: #28a745; }
        .remediation-item {
            border: 1px solid #ddd;
            margin-bottom: 15px;
            padding: 15px;
            border-radius: 5px;
        }
        .strategy-upgrade { border-left: 4px solid #007acc; }
        .strategy-patch { border-left: 4px solid #28a745; }
        .strategy-replace { border-left: 4px solid #ffc107; }
        .strategy-remove { border-left: 4px solid #dc3545; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>BD SCA Auto Remediation Report</h1>
            <p><strong>Generated:</strong> ${new Date(report.timestamp).toLocaleString()}</p>
            <p><strong>Total Vulnerabilities:</strong> ${report.metadata.totalVulnerabilities}</p>
        </div>

        <div class="summary">
            <div class="summary-card critical">
                <h3>Critical</h3>
                <h2>${report.summary.critical}</h2>
            </div>
            <div class="summary-card high">
                <h3>High</h3>
                <h2>${report.summary.high}</h2>
            </div>
            <div class="summary-card medium">
                <h3>Medium</h3>
                <h2>${report.summary.medium}</h2>
            </div>
            <div class="summary-card low">
                <h3>Low</h3>
                <h2>${report.summary.low}</h2>
            </div>
        </div>

        <h2>Remediation Plan</h2>
        <div class="remediations">
            ${report.remediations.map(remediation => `
                <div class="remediation-item strategy-${remediation.strategy}">
                    <h3>${remediation.vulnerability.componentName} v${remediation.vulnerability.componentVersionName}</h3>
                    <p><strong>Vulnerability:</strong> ${remediation.vulnerability.vulnerabilityName}</p>
                    <p><strong>Severity:</strong> <span class="severity-${remediation.vulnerability.severity.toLowerCase()}">${remediation.vulnerability.severity}</span></p>
                    <p><strong>Strategy:</strong> ${remediation.strategy.toUpperCase()}</p>
                    <p><strong>Priority:</strong> ${remediation.priority}</p>
                    <p><strong>Effort:</strong> ${remediation.estimatedEffort}</p>
                    <div>
                        <strong>Recommendations:</strong>
                        <ul>
                            ${remediation.recommendations.map(rec => `<li>${rec.description}</li>`).join('')}
                        </ul>
                    </div>
                </div>
            `).join('')}
        </div>
    </div>
</body>
</html>
    `;
  }
}

module.exports = ReportGenerator;