const NVDClient = require('./src/nvd/nvdClient');

async function testNVDSimple() {
    console.log('🧪 Testing NVD Client with specific CVEs...');

    const nvdClient = new NVDClient();

    // Test with specific CVE IDs that should exist in NVD
    const testCVEs = [
        'CVE-2021-3773',
        'CVE-2022-1055',
        'CVE-2021-46973'
    ];

    console.log(`🔍 Testing ${testCVEs.length} specific CVEs...`);

    for (const cveId of testCVEs) {
        try {
            console.log(`\n📋 Processing: ${cveId}`);
            const result = await nvdClient.fetchCVEDetails(cveId);

            if (result) {
                console.log(`✅ ${cveId}: Found in NVD`);
                console.log(`  • Description: ${result.description.substring(0, 100)}...`);
                console.log(`  • Published: ${result.published}`);
                console.log(`  • CVSS V3: ${result.cvssV3?.baseScore || 'N/A'}`);
                console.log(`  • CVSS V2: ${result.cvssV2?.baseScore || 'N/A'}`);

                // Test CPE extraction
                const cpeInfo = nvdClient.extractCPEInfo(result);
                console.log(`  • CPE Count: ${cpeInfo.cpeList.length}`);
                console.log(`  • Linux Related: ${cpeInfo.linuxRelated.isLinuxRelated}`);

                // Test Linux relevance check
                const linuxCheck = nvdClient.checkLinuxRelevance(cpeInfo, result);
                console.log(`  • Linux Relevant: ${linuxCheck.isLinuxRelevant}`);
                console.log(`  • Reason: ${linuxCheck.reason}`);

            } else {
                console.log(`❌ ${cveId}: Not found in NVD`);
            }

            // Wait between requests to respect rate limits
            await new Promise(resolve => setTimeout(resolve, 2000));

        } catch (error) {
            console.error(`❌ Error processing ${cveId}:`, error.message);
        }
    }

    console.log('\n🧪 Testing batch processing...');
    const batchResults = await nvdClient.processCVEBatch(testCVEs, 3);

    console.log('\n📊 Batch Results Summary:');
    batchResults.forEach(result => {
        console.log(`  • ${result.cveId}: ${result.nvdFound ? '✅ Found' : '❌ Not Found'} - ${result.isLinuxRelevant ? 'Linux Relevant' : 'Not Linux Relevant'}`);
    });
}

testNVDSimple().catch(console.error);