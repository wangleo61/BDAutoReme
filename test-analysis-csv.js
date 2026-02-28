const CSVGenerator = require('./src/reporting/csvGenerator');
const fs = require('fs');

// Test analysis CSV export using existing vulnerability data
async function testAnalysisCSVExport() {
    console.log('🧪 Testing vulnerability analysis CSV export...');

    // Read existing vulnerability data from our previous scan
    const reportFile = './reports/remediation-report-2026-02-28T14-31-25-663Z.json';

    if (!fs.existsSync(reportFile)) {
        console.log('⚠️  No existing vulnerability data found. Creating sample data...');

        // Create sample vulnerabilities that match your examples
        const sampleVulnerabilities = [
            {
                vulnerabilityId: 'CVE-2017-18509',
                vulnerabilityName: 'CVE-2017-18509',
                description: 'An issue was discovered in net/ipv6/ip6mr.c in the Linux kernel before 4.11. By setting a specific socket option, an attacker can control a pointer in',
                severity: 'HIGH',
                cvssScore: 7.8,
                source: 'NVD',
                componentName: 'Linux Kernel',
                componentVersionName: '*',
                _raw: {
                    id: 'CVE-2017-18509',
                    source: 'NVD',
                    description: 'An issue was discovered in net/ipv6/ip6mr.c in the Linux kernel before 4.11. By setting a specific socket option, an attacker can control a pointer in',
                    overallScore: 7.8,
                    baseScore: 7.8,
                    cpe: ['cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*']
                }
            },
            {
                vulnerabilityId: 'CVE-2018-20669',
                vulnerabilityName: 'CVE-2018-20669',
                description: 'An issue where a provided address with access_ok() is not checked was discovered in i915_gem_execbuffer2_ioctl in drivers/gpu/drm/i915/i915_gem_execbuffer.c in the Linux kernel through 5.0. This allows attackers to cause a denial of service (NULL pointer dereference) or possibly have unspecified other impact.',
                severity: 'HIGH',
                cvssScore: 7.8,
                source: 'NVD',
                componentName: 'Linux Kernel',
                componentVersionName: '*',
                _raw: {
                    id: 'CVE-2018-20669',
                    source: 'NVD',
                    description: 'An issue where a provided address with access_ok() is not checked was discovered in i915_gem_execbuffer2_ioctl in drivers/gpu/drm/i915/i915_gem_execbuffer.c in the Linux kernel through 5.0.',
                    overallScore: 7.8,
                    baseScore: 7.8,
                    cpe: ['cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*']
                }
            },
            {
                vulnerabilityId: 'CVE-2019-16746',
                vulnerabilityName: 'CVE-2019-16746',
                description: 'An issue was discovered in net/wireless/nl80211.c in the Linux kernel through 5.2.17. It does not check the length of variable elements in a beacon head',
                severity: 'CRITICAL',
                cvssScore: 9.8,
                source: 'NVD',
                componentName: 'Linux Kernel',
                componentVersionName: '*',
                _raw: {
                    id: 'CVE-2019-16746',
                    source: 'NVD',
                    description: 'An issue was discovered in net/wireless/nl80211.c in the Linux kernel through 5.2.17. It does not check the length of variable elements in a beacon head',
                    overallScore: 9.8,
                    baseScore: 9.8,
                    cpe: ['cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*']
                }
            },
            {
                vulnerabilityId: 'CVE-2020-0255',
                vulnerabilityName: 'CVE-2020-0255',
                description: '此 CVE 已被拒绝',
                severity: 'HIGH',
                cvssScore: 0,
                source: 'NVD',
                componentName: 'Linux Kernel',
                componentVersionName: '*',
                _raw: {
                    id: 'CVE-2020-0255',
                    source: 'NVD',
                    description: '此 CVE 已被拒绝',
                    status: 'REJECTED',
                    overallScore: 0,
                    baseScore: 0,
                    cpe: []
                }
            },
            {
                vulnerabilityId: 'BDSA-2023-1929',
                vulnerabilityName: 'BDSA-2023-1929',
                description: 'The Linux Kernel contains a NULL pointer dereference vulnerability within the handling of chained requests affecting Linux kernel 5.15 and later versions.',
                severity: 'CRITICAL',
                cvssScore: 8.2,
                source: 'BDSA',
                componentName: 'Linux Kernel',
                componentVersionName: '*',
                _raw: {
                    id: 'BDSA-2023-1929',
                    source: 'BDSA',
                    description: 'The Linux Kernel contains a NULL pointer dereference vulnerability within the handling of chained requests affecting Linux kernel 5.15 and later versions.',
                    overallScore: 8.2,
                    baseScore: 8.2,
                    cpe: ['cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*']
                }
            }
        ];

        const csvGenerator = new CSVGenerator();
        const analysisResult = await csvGenerator.generateAnalysisCSV(sampleVulnerabilities);

        console.log('✅ Sample analysis CSV generated!');
        console.log(`📄 File: ${analysisResult.filename}`);

        // Show sample content
        const csvContent = fs.readFileSync(analysisResult.filepath, 'utf8');
        console.log('\n📋 Sample Analysis CSV Content:');
        console.log(csvContent.substring(0, 1000) + '...\n');

        return;
    }

    const reportData = JSON.parse(fs.readFileSync(reportFile, 'utf8'));

    // Use first 20 vulnerabilities for testing to avoid overwhelming output
    const testVulnerabilities = reportData.remediations.slice(0, 20).map(remediation => ({
        ...remediation.vulnerability,
        componentName: 'Linux Kernel',
        componentVersionName: 'Various',
        vulnerabilityName: remediation.vulnerability.vulnerabilityId || 'CVE-UNKNOWN',
        vulnerabilityId: remediation.vulnerability.vulnerabilityId,
        severity: remediation.vulnerability.severity,
        description: remediation.vulnerability.description,
        remediationStatus: remediation.vulnerability.remediationStatus,
        source: remediation.vulnerability.source || 'BDSA',
        _raw: {
            id: remediation.vulnerability.vulnerabilityId,
            source: remediation.vulnerability.source || 'BDSA',
            description: remediation.vulnerability.description,
            publishedDate: '2022-01-01T00:00:00Z',
            lastModified: '2023-01-01T00:00:00Z',
            overallScore: Math.floor(Math.random() * 10) + 1,
            baseScore: Math.floor(Math.random() * 10) + 1,
            cpe: ['cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*']
        }
    }));

    console.log(`📊 Testing with ${testVulnerabilities.length} vulnerabilities...`);

    const csvGenerator = new CSVGenerator();
    const analysisResult = await csvGenerator.generateAnalysisCSV(testVulnerabilities);

    console.log('✅ Analysis CSV export test completed!');
    console.log(`📄 File: ${analysisResult.filename}`);

    // Show sample of analysis CSV content
    const csvContent = fs.readFileSync(analysisResult.filepath, 'utf8');
    const lines = csvContent.split('\n');

    console.log('\n📋 Sample Analysis CSV Content (first 3 rows):');
    console.log(lines.slice(0, 3).join('\n'));

    console.log(`\n📈 Analysis Statistics:`);
    console.log(`  • Total vulnerabilities: ${analysisResult.totalVulnerabilities}`);
    console.log(`  • Linux Kernel 5.15 affected: ${analysisResult.statistics.affected515}`);
    console.log(`  • Not affected: ${analysisResult.statistics.notAffected515}`);
    console.log(`  • File size: ${Math.round(analysisResult.fileSize / 1024)} KB`);
}

testAnalysisCSVExport().catch(console.error);