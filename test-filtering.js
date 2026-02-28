const NVDIntegration = require('./src/nvd/nvdIntegration');

async function testFiltering() {
    console.log('🧪 Testing vulnerability filtering capabilities...');

    const integration = new NVDIntegration();

    // Test different filtering scenarios
    const testCases = [
        {
            name: 'High Severity CVEs Only',
            filterCriteria: {
                severity: ['CRITICAL', 'HIGH'],
                cveOnly: true
            },
            limit: 5
        },
        {
            name: 'Recent CVEs (2022-2023)',
            filterCriteria: {
                cvePattern: 'CVE-202[2-3].*',
                cveOnly: true
            },
            limit: 5
        },
        {
            name: 'High CVSS Score (8.0+)',
            filterCriteria: {
                cvssMin: 8.0,
                cveOnly: true
            },
            limit: 5
        },
        {
            name: 'NVD Source Only',
            filterCriteria: {
                source: ['NVD'],
                cveOnly: true
            },
            limit: 5
        }
    ];

    for (const testCase of testCases) {
        console.log(`\n🔍 Test Case: ${testCase.name}`);
        console.log(`📋 Filter: ${JSON.stringify(testCase.filterCriteria, null, 2)}`);

        try {
            const result = await integration.processVulnerabilitiesWithNVD(
                'EleutherAI/pile',
                'pythia-70m',
                testCase.limit,
                { filterCriteria: testCase.filterCriteria }
            );

            if (result) {
                console.log(`✅ ${testCase.name} completed successfully`);
                console.log(`📊 Summary:`);
                console.log(`  • Total processed: ${result.report.summary.totalVulnerabilities}`);
                console.log(`  • NVD verified: ${result.report.summary.nvdFound}`);
                console.log(`  • Linux relevant: ${result.report.summary.linuxRelevant}`);
                console.log(`  • Marked for ignore: ${result.report.summary.markedIgnore}`);
            } else {
                console.log(`⚠️ ${testCase.name}: No results (likely no matches found)`);
            }

        } catch (error) {
            console.error(`❌ ${testCase.name} failed:`, error.message);
        }

        // Wait between test cases to avoid overwhelming the system
        console.log('⏳ Waiting 30 seconds before next test case...');
        await new Promise(resolve => setTimeout(resolve, 30000));
    }

    console.log('\n🎉 Filtering test completed!');
}

// Only run specific test if requested
const args = process.argv.slice(2);
const testIndex = args[0] ? parseInt(args[0]) : null;

if (testIndex !== null) {
    console.log(`Running test case ${testIndex} only...`);
    // Run only the specified test case
} else {
    testFiltering().catch(console.error);
}