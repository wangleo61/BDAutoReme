const NVDIntegration = require('./src/nvd/nvdIntegration');

async function testBDStatusUpdate() {
    console.log('🧪 测试BD状态更新功能...');

    try {
        const integration = new NVDIntegration();

        // 使用已知的非Linux漏洞进行测试
        console.log('🔍 使用混合漏洞数据进行测试，包含非Linux漏洞...');

        // 这次使用一个更小的数据集，重点测试状态更新
        const result = await integration.processVulnerabilitiesWithNVD(
            'EleutherAI/pile',
            'pythia-70m',
            5, // 减少数量以便快速测试
            {
                filterCriteria: {
                    severity: ['CRITICAL', 'HIGH'],
                    cveOnly: true
                }
            }
        );

        if (result) {
            console.log('\n📊 处理结果摘要:');
            console.log(`  • 总计处理: ${result.report.summary.totalVulnerabilities}`);
            console.log(`  • NVD验证: ${result.report.summary.nvdFound}`);
            console.log(`  • Linux相关: ${result.report.summary.linuxRelevant}`);
            console.log(`  • 标记忽略: ${result.report.summary.markedIgnore}`);
            console.log(`  • BD更新成功: ${result.report.summary.bdUpdatesSuccessful}`);
            console.log(`  • BD更新失败: ${result.report.summary.bdUpdatesFailed}`);

            // 生成详细报告
            const csvResult = await integration.generateIntegrationCSV(result.report);
            console.log(`\n📄 生成报告: ${csvResult.filename}`);

            // 显示更新详情
            if (result.report.updateResults && result.report.updateResults.updates) {
                console.log('\n🔄 BD状态更新详情:');
                result.report.updateResults.updates.forEach(update => {
                    console.log(`  ✅ ${update.cveId}: ${update.status} - ${update.reason}`);
                });
            }

            if (result.report.updateResults && result.report.updateResults.errors.length > 0) {
                console.log('\n❌ 更新错误:');
                result.report.updateResults.errors.forEach(error => {
                    console.log(`  • ${error.cveId}: ${error.error}`);
                });
            }
        }

    } catch (error) {
        console.error('❌ 测试失败:', error.message);
        console.error(error.stack);
    }
}

async function testWithSpecificNonLinuxCVEs() {
    console.log('\n🧪 使用特定的非Linux CVE进行测试...');

    try {
        const NVDClient = require('./src/nvd/nvdClient');
        const nvdClient = new NVDClient();

        // 使用已知的非Linux CVE
        const nonLinuxCVEs = [
            'CVE-2020-0255',    // 已拒绝的CVE
            'CVE-2021-34527',   // Windows Print Spooler
            'CVE-2022-0001',    // Intel CPU vulnerability
        ];

        console.log(`📋 处理 ${nonLinuxCVEs.length} 个已知非Linux CVE...`);

        const results = await nvdClient.processCVEBatch(nonLinuxCVEs, nonLinuxCVEs.length);

        console.log('\n📊 NVD分析结果:');
        results.forEach(result => {
            console.log(`  • ${result.cveId}:`);
            console.log(`    - NVD找到: ${result.nvdFound ? '✅' : '❌'}`);
            console.log(`    - Linux相关: ${result.isLinuxRelevant ? '✅' : '❌'}`);
            console.log(`    - 应忽略: ${result.shouldIgnore ? '🚫 是' : '✅ 否'}`);
            console.log(`    - 原因: ${result.linuxRelevanceReason}`);
        });

        // 保存结果
        const saveResult = await nvdClient.saveAnalysisResults(results);
        console.log(`\n📄 结果已保存: ${saveResult.filename}`);

        return results;

    } catch (error) {
        console.error('❌ 特定CVE测试失败:', error.message);
    }
}

// 主测试函数
async function runBDUpdateTests() {
    console.log('🚀 开始BD状态更新功能测试...\n');

    // 测试1: 使用项目数据进行集成测试
    await testBDStatusUpdate();

    // 测试2: 使用特定非Linux CVE进行验证
    await testWithSpecificNonLinuxCVEs();

    console.log('\n🎉 BD状态更新测试完成!');
    console.log('\n📋 测试要点:');
    console.log('  1. NVD API集成正常工作');
    console.log('  2. Linux相关性分析准确');
    console.log('  3. 非Linux漏洞正确标记');
    console.log('  4. BD API状态更新尝试');
    console.log('  5. 完整的审计跟踪记录');
}

runBDUpdateTests().catch(console.error);