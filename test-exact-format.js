const CSVGenerator = require('./src/reporting/csvGenerator');

// Test with exact vulnerability examples from your specification
async function testExactFormat() {
    console.log('🧪 Testing exact vulnerability analysis format...');

    // Sample vulnerabilities matching your specification exactly
    const exactVulnerabilities = [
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
                cpe: [
                    'cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*',
                    'cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*'
                ]
            }
        },
        {
            vulnerabilityId: 'CVE-2018-20669',
            vulnerabilityName: 'CVE-2018-20669',
            description: 'An issue where a provided address with access_ok() is not checked was discovered in i915_gem_execbuffer2_ioctl in drivers/gpu/drm/i915/i915_gem_execbu',
            severity: 'HIGH',
            cvssScore: 7.8,
            source: 'NVD',
            componentName: 'Linux Kernel',
            componentVersionName: '*',
            _raw: {
                id: 'CVE-2018-20669',
                source: 'NVD',
                description: 'An issue where a provided address with access_ok() is not checked was discovered in i915_gem_execbuffer2_ioctl in drivers/gpu/drm/i915/i915_gem_execbuffer2.c in the Linux kernel through 5.0.',
                overallScore: 7.8,
                baseScore: 7.8,
                cpe: ['cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*']
            }
        },
        {
            vulnerabilityId: 'CVE-2019-16746',
            vulnerabilityName: 'CVE-2019-16746',
            description: 'An issue was discovered in net/wireless/nl80211.c in the Linux kernel through 5.2.17. It does not check the length of variable elements in a beacon he',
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
            vulnerabilityId: 'BDSA-2023-5555',
            vulnerabilityName: 'BDSA-2023-5555',
            description: 'The Linux Kernel in version 5.15 and later contains a memory corruption vulnerability that allows local privilege escalation.',
            severity: 'CRITICAL',
            cvssScore: 8.8,
            source: 'BDSA',
            componentName: 'Linux Kernel',
            componentVersionName: '*',
            _raw: {
                id: 'BDSA-2023-5555',
                source: 'BDSA',
                description: 'The Linux Kernel in version 5.15 and later contains a memory corruption vulnerability that allows local privilege escalation.',
                overallScore: 8.8,
                baseScore: 8.8,
                cpe: ['cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*']
            }
        }
    ];

    console.log(`📊 Generating analysis for ${exactVulnerabilities.length} test vulnerabilities...`);

    const csvGenerator = new CSVGenerator();
    const analysisResult = await csvGenerator.generateAnalysisCSV(exactVulnerabilities);

    console.log('✅ Analysis CSV generated successfully!');
    console.log(`📄 File: ${analysisResult.filename}`);

    // Read and display the generated content
    const fs = require('fs');
    const csvContent = fs.readFileSync(analysisResult.filepath, 'utf8');

    console.log('\n📋 Generated Analysis CSV (exact format):');
    console.log('=' .repeat(120));
    console.log(csvContent);
    console.log('=' .repeat(120));

    console.log(`\n📈 Final Statistics:`);
    console.log(`  • Total analyzed: ${analysisResult.statistics.affected515 + analysisResult.statistics.notAffected515}`);
    console.log(`  • Linux Kernel 5.15 affected: ${analysisResult.statistics.affected515}`);
    console.log(`  • Not affected: ${analysisResult.statistics.notAffected515}`);
    console.log(`  • NVD verified: ${analysisResult.statistics.nvdVerified}`);
    console.log(`  • Rejected CVEs: ${analysisResult.statistics.rejected}`);
    console.log(`  • Critical severity: ${analysisResult.statistics.severityCount['严重'] || 0}`);
    console.log(`  • High severity: ${analysisResult.statistics.severityCount['高'] || 0}`);
}

testExactFormat().catch(console.error);