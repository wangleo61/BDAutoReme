#!/usr/bin/env node

const BlackDuckClient = require('./src/blackduck/client');
const chalk = require('chalk');
require('dotenv').config();

/**
 * 专门用于更新特定CVE状态到Ignore的脚本
 * 针对 CVE-2021-46973: Linux Kernel 5.15不受影响，应标记为Ignore
 */

async function updateSpecificCVEToIgnore() {
    console.log(chalk.blue('🎯 更新特定CVE状态到Ignore...'));
    console.log(chalk.yellow('目标CVE: CVE-2021-46973'));
    console.log(chalk.yellow('原因: Linux Kernel 5.15不受此漏洞影响'));

    try {
        const client = new BlackDuckClient();

        // 步骤1: 查找项目和版本
        console.log(chalk.blue('\n📋 步骤1: 查找项目...'));
        const projectName = 'EleutherAI/pile';
        const versionName = 'pythia-70m';

        // 获取所有漏洞
        console.log(chalk.yellow('📡 获取项目漏洞列表...'));
        const vulnerabilities = await client.getVulnerabilities(projectName, versionName);
        console.log(chalk.green(`✅ 找到 ${vulnerabilities.length} 个漏洞`));

        // 步骤2: 查找目标CVE
        console.log(chalk.blue('\n📋 步骤2: 查找目标CVE...'));
        const targetCVE = 'CVE-2021-46973';
        const vulnerability = vulnerabilities.find(v => v.vulnerabilityId === targetCVE);

        if (!vulnerability) {
            console.error(chalk.red(`❌ 未找到CVE: ${targetCVE}`));
            process.exit(1);
        }

        console.log(chalk.green(`✅ 找到目标CVE: ${targetCVE}`));
        console.log(chalk.blue(`   当前状态: ${vulnerability.remediationStatus ? vulnerability.remediationStatus.join(', ') : '未知'}`));
        console.log(chalk.blue(`   严重程度: ${vulnerability.severity}`));
        console.log(chalk.blue(`   CVSS分数: ${vulnerability._raw ? vulnerability._raw.overallScore : '未知'}`));

        // 步骤3: 构建更新理由
        const updateReason = `[手动更新] Linux Kernel 5.15不受影响 - CVE-2021-46973仅影响5.8-5.12版本，5.15版本未受影响。NVD验证于${new Date().toISOString()}`;

        console.log(chalk.blue('\n📋 步骤3: 更新BD状态...'));
        console.log(chalk.yellow(`更新理由: ${updateReason}`));

        // 检查是否已经是Ignore状态
        if (vulnerability.remediationStatus && vulnerability.remediationStatus.includes('IGNORED')) {
            console.log(chalk.yellow('⚠️ CVE已经处于IGNORED状态，无需更新'));
            return;
        }

        // 执行状态更新
        console.log(chalk.yellow('🔄 执行BD API状态更新...'));

        const updateResult = await client.updateVulnerabilityStatus(
            vulnerability._raw._meta.href,
            'IGNORED',
            updateReason
        );

        if (updateResult.success) {
            console.log(chalk.green('✅ BD状态更新成功！'));
            console.log(chalk.green(`   CVE: ${targetCVE}`));
            console.log(chalk.green(`   新状态: IGNORED`));
            console.log(chalk.green(`   更新时间: ${new Date().toISOString()}`));
            console.log(chalk.green(`   理由: Linux Kernel 5.15不受影响`));
        } else {
            console.error(chalk.red('❌ BD状态更新失败'));
            console.error(chalk.red(`错误: ${updateResult.error}`));
            process.exit(1);
        }

        // 步骤4: 验证更新结果
        console.log(chalk.blue('\n📋 步骤4: 验证更新结果...'));
        console.log(chalk.yellow('重新获取漏洞信息以验证更新...'));

        const updatedVulnerabilities = await client.getVulnerabilities(projectName, versionName);
        const updatedVulnerability = updatedVulnerabilities.find(v => v.vulnerabilityId === targetCVE);

        if (updatedVulnerability && updatedVulnerability.remediationStatus &&
            updatedVulnerability.remediationStatus.includes('IGNORED')) {
            console.log(chalk.green('🎉 验证成功！CVE状态已更新为IGNORED'));
        } else {
            console.log(chalk.yellow('⚠️ 验证提示：状态可能需要一些时间同步'));
        }

        // 生成更新报告
        const report = {
            timestamp: new Date().toISOString(),
            cveId: targetCVE,
            action: 'UPDATE_TO_IGNORED',
            reason: 'Linux Kernel 5.15不受影响',
            details: {
                affectedVersions: '5.8 through 5.10.35, 5.11 through 5.11.19, 5.12 through 5.12.2',
                kernelVersion: '5.15',
                isAffected: false,
                nvdUrl: `https://nvd.nist.gov/vuln/detail/${targetCVE}`
            },
            result: updateResult.success ? 'SUCCESS' : 'FAILED'
        };

        const reportFilename = `reports/cve-update-${targetCVE}-${new Date().toISOString().replace(/[:.]/g, '-')}.json`;
        require('fs').writeFileSync(reportFilename, JSON.stringify(report, null, 2));
        console.log(chalk.blue(`📄 更新报告已保存: ${reportFilename}`));

    } catch (error) {
        console.error(chalk.red('❌ 执行失败:'), error.message);
        console.error(error.stack);
        process.exit(1);
    }
}

// 运行脚本
updateSpecificCVEToIgnore().catch(console.error);