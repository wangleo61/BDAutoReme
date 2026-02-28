const NVDClient = require('./src/nvd/nvdClient');

async function testMixedVulnerabilities() {
    console.log('🧪 Testing mixed Linux and non-Linux vulnerabilities...');

    // Test with a mix of Linux and non-Linux CVEs
    const mixedCVEs = [
        // Linux kernel vulnerabilities (should NOT be ignored)
        'CVE-2021-3773',    // Linux netfilter vulnerability
        'CVE-2022-1055',    // Linux kernel use-after-free
        'CVE-2021-46973',   // Linux kernel vulnerability

        // Non-Linux vulnerabilities (should be marked for ignore)
        'CVE-2020-0255',    // Rejected CVE (should be ignored)
        'CVE-2021-44228',   // Log4j vulnerability (not Linux kernel)
        'CVE-2021-45046',   // Log4j vulnerability (not Linux kernel)
        'CVE-2019-11043',   // PHP vulnerability (not Linux kernel)
        'CVE-2020-1472',    // Windows Netlogon vulnerability (not Linux kernel)
        'CVE-2021-34527',   // Windows Print Spooler (not Linux kernel)
        'CVE-2022-0001'     // Intel CPU vulnerability (not Linux kernel specific)
    ];

    const nvdClient = new NVDClient();
    console.log(`🔍 Processing ${mixedCVEs.length} mixed CVEs...`);

    const results = await nvdClient.processCVEBatch(mixedCVEs, mixedCVEs.length);

    console.log('\n📊 Results Summary:');
    console.log(`  • Total processed: ${results.length}`);

    const nvdFound = results.filter(r => r.nvdFound);
    const linuxRelevant = results.filter(r => r.isLinuxRelevant);
    const shouldIgnore = results.filter(r => r.shouldIgnore);

    console.log(`  • NVD found: ${nvdFound.length}`);
    console.log(`  • Linux relevant: ${linuxRelevant.length}`);
    console.log(`  • Should ignore: ${shouldIgnore.length}`);

    console.log('\n📋 Detailed Results:');
    results.forEach(result => {
        console.log(`  • ${result.cveId}:`);
        console.log(`    - NVD Found: ${result.nvdFound ? '✅' : '❌'}`);
        console.log(`    - Linux Relevant: ${result.isLinuxRelevant ? '✅' : '❌'}`);
        console.log(`    - Should Ignore: ${result.shouldIgnore ? '🚫 YES' : '✅ NO'}`);
        console.log(`    - Reason: ${result.linuxRelevanceReason}`);
        if (result.nvdFound) {
            console.log(`    - CVSS V3: ${result.cvssV3Score || 'N/A'}`);
            console.log(`    - CPE Count: ${result.cpeCount}`);
            console.log(`    - Linux CPE Count: ${result.linuxCpeCount}`);
        }
        console.log('');
    });

    console.log('🏁 Test completed!');

    // Save results
    const saveResult = await nvdClient.saveAnalysisResults(results);
    console.log(`📄 Results saved: ${saveResult.filename}`);

    // Generate CSV
    const csvResult = await nvdClient.generateAnalysisCSV(results);
    console.log(`📄 CSV saved: ${csvResult.filename}`);

    return results;
}

testMixedVulnerabilities().catch(console.error);