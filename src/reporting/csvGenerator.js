const fs = require('fs');
const path = require('path');

class CSVGenerator {
    constructor() {
        this.reportsDir = path.join(process.cwd(), 'reports');
        this.ensureReportsDirectory();
    }

    ensureReportsDirectory() {
        if (!fs.existsSync(this.reportsDir)) {
            fs.mkdirSync(this.reportsDir, { recursive: true });
        }
    }

    escapeCSVField(field) {
        if (field === null || field === undefined) {
            return '';
        }

        const stringField = String(field);

        // If field contains comma, newline, or quote, wrap in quotes and escape internal quotes
        if (stringField.includes(',') || stringField.includes('\n') || stringField.includes('\r') || stringField.includes('"')) {
            return '"' + stringField.replace(/"/g, '""') + '"';
        }

        return stringField;
    }

    formatDate(dateString) {
        if (!dateString) return '';
        try {
            return new Date(dateString).toISOString().split('T')[0];
        } catch (error) {
            return dateString;
        }
    }

    formatArray(arr) {
        if (!Array.isArray(arr)) return '';
        return arr.join('; ');
    }

    async generateCSV(vulnerabilities, options = {}) {
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
        const filename = `vulnerability-report-${timestamp}.csv`;
        const filepath = path.join(this.reportsDir, filename);

        console.log('📊 Generating CSV report...');

        // CSV Headers
        const headers = [
            'CVE_ID',
            'Vulnerability_Name',
            'Severity',
            'CVSS_Score',
            'CVSS_Vector',
            'Component_Name',
            'Component_Version',
            'Description',
            'Remediation_Status',
            'CWE_ID',
            'Source',
            'Published_Date',
            'Last_Modified_Date',
            'Base_Score',
            'Exploitability_Score',
            'Impact_Score',
            'Attack_Vector',
            'Attack_Complexity',
            'Privileges_Required',
            'User_Interaction',
            'Scope',
            'Confidentiality_Impact',
            'Integrity_Impact',
            'Availability_Impact'
        ];

        const csvRows = [];
        csvRows.push(headers.join(','));

        // Process each vulnerability
        vulnerabilities.forEach((vuln, index) => {
            const raw = vuln._raw || {};

            // Extract detailed CVE information
            const cveId = raw.id || vuln.vulnerabilityId || vuln.vulnerabilityName || '';
            const cvssV3 = raw.cvss3 || {};
            const cvssV2 = raw.cvss2 || {};

            const row = [
                this.escapeCSVField(cveId),
                this.escapeCSVField(vuln.vulnerabilityName || raw.vulnerabilityName || ''),
                this.escapeCSVField(vuln.severity || raw.severity || ''),
                this.escapeCSVField(raw.overallScore || vuln.cvssScore || raw.baseScore || ''),
                this.escapeCSVField(raw.cvssVector || vuln.cvssVector || cvssV3.vector || cvssV2.vector || ''),
                this.escapeCSVField(vuln.componentName || ''),
                this.escapeCSVField(vuln.componentVersionName || ''),
                this.escapeCSVField((vuln.description || raw.description || '').replace(/\n/g, ' ').substring(0, 500)),
                this.escapeCSVField(this.formatArray(vuln.remediationStatus || raw.remediationStatus || [])),
                this.escapeCSVField(this.formatArray(raw.cweIds || vuln.cweId || [])),
                this.escapeCSVField(vuln.source || raw.source || ''),
                this.escapeCSVField(this.formatDate(raw.publishedDate || vuln.vulnerabilityPublishedDate)),
                this.escapeCSVField(this.formatDate(raw.lastModified || vuln.vulnerabilityUpdatedDate)),
                this.escapeCSVField(raw.baseScore || cvssV3.baseScore || cvssV2.baseScore || ''),
                this.escapeCSVField(cvssV3.exploitabilityScore || cvssV2.exploitabilityScore || ''),
                this.escapeCSVField(cvssV3.impactScore || cvssV2.impactScore || ''),
                this.escapeCSVField(cvssV3.attackVector || cvssV2.accessVector || ''),
                this.escapeCSVField(cvssV3.attackComplexity || cvssV2.accessComplexity || ''),
                this.escapeCSVField(cvssV3.privilegesRequired || ''),
                this.escapeCSVField(cvssV3.userInteraction || ''),
                this.escapeCSVField(cvssV3.scope || ''),
                this.escapeCSVField(cvssV3.confidentialityImpact || cvssV2.confidentialityImpact || ''),
                this.escapeCSVField(cvssV3.integrityImpact || cvssV2.integrityImpact || ''),
                this.escapeCSVField(cvssV3.availabilityImpact || cvssV2.availabilityImpact || '')
            ];

            csvRows.push(row.join(','));

            // Progress indicator for large datasets
            if ((index + 1) % 1000 === 0) {
                console.log(`  → Processed ${index + 1}/${vulnerabilities.length} vulnerabilities...`);
            }
        });

        // Write CSV file
        fs.writeFileSync(filepath, csvRows.join('\n'), 'utf8');

        console.log(`✓ CSV report generated: ${filename}`);
        console.log(`  → Total vulnerabilities: ${vulnerabilities.length}`);
        console.log(`  → File size: ${Math.round(fs.statSync(filepath).size / 1024)} KB`);

        return {
            filename,
            filepath,
            totalVulnerabilities: vulnerabilities.length,
            fileSize: fs.statSync(filepath).size
        };
    }

    async generateSummaryCSV(vulnerabilities, options = {}) {
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
        const filename = `vulnerability-summary-${timestamp}.csv`;
        const filepath = path.join(this.reportsDir, filename);

        console.log('📊 Generating summary CSV report...');

        // Count vulnerabilities by severity
        const severityCounts = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0,
            'INFO': 0
        };

        // Count by component
        const componentCounts = {};

        // Count by CVE source
        const sourceCounts = {};

        vulnerabilities.forEach(vuln => {
            const severity = (vuln.severity || 'UNKNOWN').toUpperCase();
            severityCounts[severity] = (severityCounts[severity] || 0) + 1;

            const component = vuln.componentName || 'Unknown Component';
            componentCounts[component] = (componentCounts[component] || 0) + 1;

            const source = vuln.source || vuln._raw?.source || 'Unknown Source';
            sourceCounts[source] = (sourceCounts[source] || 0) + 1;
        });

        const csvContent = [
            '# Vulnerability Summary Report',
            `# Generated: ${new Date().toISOString()}`,
            `# Total Vulnerabilities: ${vulnerabilities.length}`,
            '',
            'Category,Type,Count',
            `Severity,Critical,${severityCounts.CRITICAL}`,
            `Severity,High,${severityCounts.HIGH}`,
            `Severity,Medium,${severityCounts.MEDIUM}`,
            `Severity,Low,${severityCounts.LOW}`,
            `Severity,Info,${severityCounts.INFO || 0}`,
            '',
            'Source Statistics,Type,Count',
            ...Object.entries(sourceCounts).map(([source, count]) =>
                `Source,${this.escapeCSVField(source)},${count}`
            ),
            '',
            'Top Components (by vulnerability count),Component,Count',
            ...Object.entries(componentCounts)
                .sort(([,a], [,b]) => b - a)
                .slice(0, 20)
                .map(([component, count]) =>
                    `Component,${this.escapeCSVField(component)},${count}`
                )
        ].join('\n');

        fs.writeFileSync(filepath, csvContent, 'utf8');

        console.log(`✓ Summary CSV report generated: ${filename}`);

        return {
            filename,
            filepath,
            severityCounts,
            componentCounts: Object.keys(componentCounts).length,
            sourceCounts: Object.keys(sourceCounts).length
        };
    }
}

module.exports = CSVGenerator;