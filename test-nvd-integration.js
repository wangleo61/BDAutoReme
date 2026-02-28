const NVDIntegration = require('./src/nvd/nvdIntegration');

async function testNVDIntegration() {
    console.log('🧪 Testing NVD Integration with EleutherAI/pile project...');

    try {
        const integration = new NVDIntegration();

        // Test with 10 CVE records as requested
        const result = await integration.processVulnerabilitiesWithNVD(
            'EleutherAI/pile',
            'pythia-70m',
            10  // Process only 10 CVEs
        );

        console.log('\n🎉 NVD Integration Test Completed!');
        console.log(`📄 Report file: ${result.filename}`);

        // Generate CSV report
        console.log('\n📊 Generating integration CSV report...');
        const csvResult = await integration.generateIntegrationCSV(result.report);
        console.log(`📄 CSV file: ${csvResult.filename}`);

        console.log('\n📈 Final Summary:');
        const summary = result.report.summary;
        console.log(`  • Total vulnerabilities: ${summary.totalVulnerabilities}`);
        console.log(`  • NVD processed: ${summary.nvdProcessed}`);
        console.log(`  • NVD found: ${summary.nvdFound}`);
        console.log(`  • Linux relevant: ${summary.linuxRelevant}`);
        console.log(`  • Marked ignore: ${summary.markedIgnore}`);
        console.log(`  • BD updates successful: ${summary.bdUpdatesSuccessful}`);
        console.log(`  • BD updates failed: ${summary.bdUpdatesFailed}`);

    } catch (error) {
        console.error('❌ NVD Integration test failed:', error.message);
        console.error(error.stack);
    }
}

testNVDIntegration();