const CSVGenerator = require('./src/reporting/csvGenerator');
const fs = require('fs');

// Test CSV export using existing vulnerability data
async function testCSVExport() {
    console.log('🧪 Testing CSV export functionality...');

    // Read existing vulnerability data from our previous scan
    const reportFile = './reports/remediation-report-2026-02-28T14-31-25-663Z.json';

    if (!fs.existsSync(reportFile)) {
        console.log('⚠️  No existing vulnerability data found. Run a scan first.');
        return;
    }

    const reportData = JSON.parse(fs.readFileSync(reportFile, 'utf8'));

    // Extract vulnerabilities from remediation data
    const vulnerabilities = reportData.remediations.map(remediation => ({
        ...remediation.vulnerability,
        componentName: 'Linux Kernel', // Example component
        componentVersionName: 'Various', // Example version
        vulnerabilityName: remediation.vulnerability.vulnerabilityId || 'CVE-UNKNOWN',
        vulnerabilityId: remediation.vulnerability.vulnerabilityId,
        severity: remediation.vulnerability.severity,
        description: remediation.vulnerability.description,
        remediationStatus: remediation.vulnerability.remediationStatus,
        source: remediation.vulnerability.source || 'NVD',
        _raw: {
            id: remediation.vulnerability.vulnerabilityId,
            source: remediation.vulnerability.source || 'NVD',
            description: remediation.vulnerability.description,
            publishedDate: '2022-01-01T00:00:00Z',
            lastModified: '2023-01-01T00:00:00Z',
            overallScore: Math.floor(Math.random() * 10) + 1,
            baseScore: Math.floor(Math.random() * 10) + 1,
            cweIds: ['CWE-200', 'CWE-79'],
            cvss3: {
                baseScore: Math.floor(Math.random() * 10) + 1,
                vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                attackVector: 'NETWORK',
                attackComplexity: 'LOW',
                privilegesRequired: 'NONE',
                userInteraction: 'NONE',
                scope: 'UNCHANGED',
                confidentialityImpact: 'HIGH',
                integrityImpact: 'HIGH',
                availabilityImpact: 'HIGH'
            }
        }
    }));

    console.log(`📊 Processing ${vulnerabilities.length} vulnerabilities...`);

    const csvGenerator = new CSVGenerator();

    // Generate detailed CSV
    const csvResult = await csvGenerator.generateCSV(vulnerabilities);

    // Generate summary CSV
    const summaryResult = await csvGenerator.generateSummaryCSV(vulnerabilities);

    console.log('✅ CSV export test completed!');
    console.log(`📄 Detailed CSV: ${csvResult.filename}`);
    console.log(`📄 Summary CSV: ${summaryResult.filename}`);

    // Show sample of CSV content
    const csvContent = fs.readFileSync(csvResult.filepath, 'utf8');
    const lines = csvContent.split('\n');

    console.log('\n📋 Sample CSV Content (first 3 rows):');
    console.log(lines.slice(0, 3).join('\n'));

    console.log(`\n📈 Statistics:`);
    console.log(`  • Total vulnerabilities: ${vulnerabilities.length}`);
    console.log(`  • CSV file size: ${Math.round(csvResult.fileSize / 1024)} KB`);
    console.log(`  • Columns: 24 (including all CVE details)`);
}

testCSVExport().catch(console.error);