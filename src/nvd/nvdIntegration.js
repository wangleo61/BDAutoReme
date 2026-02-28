const BlackDuckClient = require('../blackduck/client');
const NVDClient = require('./nvdClient');
const fs = require('fs');
const path = require('path');

class NVDIntegration {
    constructor() {
        this.blackDuckClient = new BlackDuckClient();
        this.nvdClient = new NVDClient();
        this.reportsDir = path.join(process.cwd(), 'reports');
        this.ensureReportsDirectory();
    }

    ensureReportsDirectory() {
        if (!fs.existsSync(this.reportsDir)) {
            fs.mkdirSync(this.reportsDir, { recursive: true });
        }
    }

    async processVulnerabilitiesWithNVD(projectName, versionName, limit = 10, options = {}) {
        console.log('🚀 Starting NVD integration process...');
        console.log(`📋 Project: ${projectName}`);
        console.log(`📦 Version: ${versionName || 'latest'}`);
        console.log(`🔢 Processing limit: ${limit} CVEs`);

        if (options.filterCriteria) {
            console.log(`🔍 Filter criteria: ${JSON.stringify(options.filterCriteria)}`);
        }

        const updateBDStatus = options.updateBDStatus || false;
        if (updateBDStatus) {
            console.log(`🔄 BD状态更新: 实际更新模式 - 将更新非Linux CVE状态到Ignore`);
        } else {
            console.log(`🔄 BD状态更新: 模拟模式 - 不会实际更改BD状态`);
        }

        try {
            // Step 1: Get vulnerabilities from Black Duck
            console.log('\n🔍 Step 1: Fetching vulnerabilities from Black Duck...');
            await this.blackDuckClient.authenticate();

            const allVulnerabilities = await this.blackDuckClient.getVulnerabilities(
                projectName,
                versionName
            );

            if (!allVulnerabilities || allVulnerabilities.length === 0) {
                console.log('❌ No vulnerabilities found in Black Duck');
                return;
            }

            console.log(`✅ Found ${allVulnerabilities.length} total vulnerabilities in Black Duck`);

            // Apply filtering if specified
            let filteredVulnerabilities = this.applyVulnerabilityFilters(allVulnerabilities, options.filterCriteria);
            console.log(`📊 After filtering: ${filteredVulnerabilities.length} vulnerabilities match criteria`);

            // Limit the number for processing
            const vulnerabilities = filteredVulnerabilities.slice(0, limit);
            console.log(`🔢 Processing ${vulnerabilities.length} vulnerabilities (limited from ${filteredVulnerabilities.length})`);

            if (vulnerabilities.length === 0) {
                console.log('⚠️ No vulnerabilities match the filtering criteria');
                return;
            }

            // Step 2: Extract CVE IDs
            const cveIds = this.extractCVEIds(vulnerabilities);
            console.log(`📋 Extracted ${cveIds.length} CVE IDs for NVD validation`);

            // Step 3: Process with NVD
            console.log('\n🔍 Step 2: Processing CVEs with NVD...');
            const nvdResults = await this.nvdClient.processCVEBatch(cveIds, limit);

            // Step 4: Analyze and prepare update list
            console.log('\n🔍 Step 3: Analyzing Linux relevance...');
            const analysisResults = this.analyzeLinuxRelevance(vulnerabilities, nvdResults);

            // Step 5: Update BD SCA status for non-Linux CVEs
            console.log('\n🔍 Step 4: Updating Black Duck status for non-Linux CVEs...');
            const updateResults = await this.updateBDStatusForNonLinux(analysisResults, updateBDStatus);

            // Step 6: Save comprehensive results
            console.log('\n💾 Step 5: Saving results...');
            const reportResult = await this.saveIntegrationResults({
                projectName,
                versionName,
                vulnerabilities,
                nvdResults,
                analysisResults,
                updateResults,
                processedAt: new Date().toISOString()
            });

            console.log('\n🎉 NVD Integration Process Completed!');
            console.log(`📄 Report saved: ${reportResult.filename}`);
            console.log(`📊 Summary:`);
            console.log(`  • Total CVEs processed: ${cveIds.length}`);
            console.log(`  • NVD verified: ${nvdResults.filter(r => r.nvdFound).length}`);
            console.log(`  • Linux relevant: ${analysisResults.filter(r => r.isLinuxRelevant).length}`);
            console.log(`  • Non-Linux (marked ignore): ${analysisResults.filter(r => r.shouldIgnore).length}`);
            console.log(`  • BD status updates: ${updateResults.successful}`);

            return reportResult;

        } catch (error) {
            console.error('❌ Error in NVD integration process:', error.message);
            throw error;
        }
    }

    applyVulnerabilityFilters(vulnerabilities, filterCriteria) {
        if (!filterCriteria) {
            return vulnerabilities;
        }

        let filtered = vulnerabilities;

        // Filter by project name pattern
        if (filterCriteria.projectPattern) {
            const pattern = new RegExp(filterCriteria.projectPattern, 'i');
            filtered = filtered.filter(vuln => {
                const projectName = vuln.componentName || vuln._raw?.componentName || '';
                return pattern.test(projectName);
            });
            console.log(`  → Project filter '${filterCriteria.projectPattern}': ${filtered.length} matches`);
        }

        // Filter by version pattern
        if (filterCriteria.versionPattern) {
            const pattern = new RegExp(filterCriteria.versionPattern, 'i');
            filtered = filtered.filter(vuln => {
                const version = vuln.componentVersionName || vuln._raw?.componentVersionName || '';
                return pattern.test(version);
            });
            console.log(`  → Version filter '${filterCriteria.versionPattern}': ${filtered.length} matches`);
        }

        // Filter by severity
        if (filterCriteria.severity) {
            const targetSeverities = Array.isArray(filterCriteria.severity)
                ? filterCriteria.severity
                : [filterCriteria.severity];
            filtered = filtered.filter(vuln => {
                const severity = (vuln.severity || '').toUpperCase();
                return targetSeverities.some(s => s.toUpperCase() === severity);
            });
            console.log(`  → Severity filter [${targetSeverities.join(', ')}]: ${filtered.length} matches`);
        }

        // Filter by CVSS score range
        if (filterCriteria.cvssMin !== undefined || filterCriteria.cvssMax !== undefined) {
            filtered = filtered.filter(vuln => {
                const score = vuln.cvssScore || vuln._raw?.overallScore || vuln._raw?.baseScore || 0;
                const minOk = filterCriteria.cvssMin === undefined || score >= filterCriteria.cvssMin;
                const maxOk = filterCriteria.cvssMax === undefined || score <= filterCriteria.cvssMax;
                return minOk && maxOk;
            });
            console.log(`  → CVSS range [${filterCriteria.cvssMin || 'any'}-${filterCriteria.cvssMax || 'any'}]: ${filtered.length} matches`);
        }

        // Filter by CVE ID pattern
        if (filterCriteria.cvePattern) {
            const pattern = new RegExp(filterCriteria.cvePattern, 'i');
            filtered = filtered.filter(vuln => {
                const cveId = vuln.vulnerabilityName || vuln.vulnerabilityId || vuln._raw?.id || '';
                return pattern.test(cveId);
            });
            console.log(`  → CVE pattern '${filterCriteria.cvePattern}': ${filtered.length} matches`);
        }

        // Filter by source
        if (filterCriteria.source) {
            const targetSources = Array.isArray(filterCriteria.source)
                ? filterCriteria.source
                : [filterCriteria.source];
            filtered = filtered.filter(vuln => {
                const source = vuln.source || vuln._raw?.source || '';
                return targetSources.some(s => s.toUpperCase() === source.toUpperCase());
            });
            console.log(`  → Source filter [${targetSources.join(', ')}]: ${filtered.length} matches`);
        }

        // Filter by remediation status
        if (filterCriteria.remediationStatus) {
            const targetStatuses = Array.isArray(filterCriteria.remediationStatus)
                ? filterCriteria.remediationStatus
                : [filterCriteria.remediationStatus];
            filtered = filtered.filter(vuln => {
                const status = vuln.remediationStatus || vuln._raw?.remediationStatus || [];
                const statusArray = Array.isArray(status) ? status : [status];
                return targetStatuses.some(target =>
                    statusArray.some(s => s && s.toUpperCase() === target.toUpperCase())
                );
            });
            console.log(`  → Remediation status filter [${targetStatuses.join(', ')}]: ${filtered.length} matches`);
        }

        // Filter only CVE vulnerabilities (exclude BDSA, etc.)
        if (filterCriteria.cveOnly) {
            filtered = filtered.filter(vuln => {
                const id = vuln.vulnerabilityName || vuln.vulnerabilityId || vuln._raw?.id || '';
                return id.startsWith('CVE-');
            });
            console.log(`  → CVE-only filter: ${filtered.length} matches`);
        }

        return filtered;
    }

    extractCVEIds(vulnerabilities) {
        const cveIds = [];

        vulnerabilities.forEach(vuln => {
            // Try multiple fields for CVE ID
            const possibleIds = [
                vuln.vulnerabilityName,
                vuln.vulnerabilityId,
                vuln._raw?.id,
                vuln.id
            ];

            for (const id of possibleIds) {
                if (id && id.startsWith('CVE-')) {
                    cveIds.push(id);
                    break;
                }
            }
        });

        return [...new Set(cveIds)]; // Remove duplicates
    }

    analyzeLinuxRelevance(vulnerabilities, nvdResults) {
        console.log('🔍 Analyzing Linux relevance for CVEs...');

        const analysisResults = [];
        const nvdMap = new Map();

        // Create map for quick NVD lookup
        nvdResults.forEach(nvd => {
            nvdMap.set(nvd.cveId, nvd);
        });

        vulnerabilities.forEach((vuln, index) => {
            const cveId = this.extractCVEIds([vuln])[0];
            const nvdData = nvdMap.get(cveId);

            const analysis = {
                cveId: cveId,
                originalVulnerability: vuln,
                nvdData: nvdData,
                isLinuxRelevant: false,
                shouldIgnore: false,
                reason: '',
                updateRequired: false
            };

            if (nvdData && nvdData.nvdFound) {
                analysis.isLinuxRelevant = nvdData.isLinuxRelevant || false;
                analysis.reason = nvdData.linuxRelevanceReason;
                analysis.shouldIgnore = nvdData.shouldIgnore;
                analysis.updateRequired = nvdData.shouldIgnore; // Update BD if should ignore

                // 确保非Linux漏洞会被更新
                if (!analysis.isLinuxRelevant && analysis.shouldIgnore) {
                    console.log(`  ⚠️ 标记 ${cveId} 为需要更新状态: ${analysis.reason}`);
                }
            } else {
                analysis.reason = 'NVD数据不可用';
                analysis.shouldIgnore = false; // Don't ignore if no NVD data
            }

            analysisResults.push(analysis);

            if ((index + 1) % 5 === 0) {
                console.log(`  → Analyzed ${index + 1}/${vulnerabilities.length} vulnerabilities...`);
            }
        });

        const toIgnoreCount = analysisResults.filter(r => r.shouldIgnore).length;
        console.log(`✅ Analysis complete. ${toIgnoreCount} CVEs marked for ignore status.`);

        return analysisResults;
    }

    async updateBDStatusForNonLinux(analysisResults, actualUpdate = false) {
        const updateResults = {
            total: 0,
            successful: 0,
            failed: 0,
            errors: [],
            updates: []
        };

        const toUpdate = analysisResults.filter(r => r.updateRequired && r.shouldIgnore);
        updateResults.total = toUpdate.length;

        if (toUpdate.length === 0) {
            console.log('ℹ️ 没有漏洞需要状态更新');
            return updateResults;
        }

        if (actualUpdate) {
            console.log(`🔄 [实际更新模式] 更新 ${toUpdate.length} 个非Linux CVE的BD状态...`);
        } else {
            console.log(`🔄 [模拟模式] 模拟更新 ${toUpdate.length} 个非Linux CVE的BD状态...`);
            console.log(`💡 使用 --update-bd-status 启用实际更新`);
        }

        console.log(`📋 需要更新的CVE列表:`);
        toUpdate.forEach(analysis => {
            console.log(`  • ${analysis.cveId}: ${analysis.reason}`);
        });

        for (let i = 0; i < toUpdate.length; i++) {
            const analysis = toUpdate[i];

            try {
                console.log(`\n  → 更新进度 ${i + 1}/${toUpdate.length}: ${analysis.cveId}`);
                console.log(`    📝 更新原因: ${analysis.reason}`);

                // 获取漏洞的完整信息以确保有正确的 href
                const vuln = analysis.originalVulnerability;
                const vulnHref = vuln._raw?._meta?.href;

                if (!vulnHref) {
                    console.log(`    ⚠️ 无法获取 ${analysis.cveId} 的API链接，跳过更新`);
                    updateResults.failed++;
                    updateResults.errors.push({
                        cveId: analysis.cveId,
                        error: '无API链接',
                        timestamp: new Date().toISOString()
                    });
                    continue;
                }

                console.log(`    🔗 API链接: ${vulnHref}`);

                let updateSuccess = false;

                if (actualUpdate) {
                    // 实际更新BD状态
                    console.log(`    🔄 [实际更新] 调用BD API更新状态...`);
                    updateSuccess = await this.updateVulnerabilityStatus(
                        analysis.originalVulnerability,
                        'IGNORED',
                        `[自动标记] 非Linux相关漏洞: ${analysis.reason} - NVD分析于 ${new Date().toLocaleString('zh-CN')}`
                    );
                } else {
                    // 模拟更新
                    console.log(`    🎭 [模拟模式] 模拟BD API调用 - 不会实际更新`);
                    updateSuccess = true; // 模拟成功
                }

                if (updateSuccess) {
                    updateResults.successful++;
                    updateResults.updates.push({
                        cveId: analysis.cveId,
                        status: actualUpdate ? 'SUCCESS' : 'SIMULATED',
                        reason: analysis.reason,
                        bdHref: vulnHref,
                        timestamp: new Date().toISOString(),
                        actualUpdate: actualUpdate
                    });

                    if (actualUpdate) {
                        console.log(`    ✅ ${analysis.cveId} 已实际标记为忽略状态`);
                    } else {
                        console.log(`    🎭 ${analysis.cveId} 模拟标记为忽略状态`);
                    }
                } else {
                    updateResults.failed++;
                    updateResults.errors.push({
                        cveId: analysis.cveId,
                        error: actualUpdate ? 'BD API更新失败' : '模拟更新',
                        bdHref: vulnHref,
                        timestamp: new Date().toISOString(),
                        actualUpdate: actualUpdate
                    });
                    console.log(`    ❌ ${analysis.cveId} 状态更新失败`);
                }

                // Rate limiting - 稍微增加延迟确保稳定性
                if (i < toUpdate.length - 1) {
                    console.log(`    ⏳ 等待1.5秒避免API限流...`);
                    await new Promise(resolve => setTimeout(resolve, 1500));
                }

            } catch (error) {
                updateResults.failed++;
                updateResults.errors.push({
                    cveId: analysis.cveId,
                    error: error.message,
                    timestamp: new Date().toISOString()
                });
                console.error(`    ❌ 更新 ${analysis.cveId} 时出错:`, error.message);
            }
        }

        console.log(`\n📊 BD状态更新完成:`);
        if (actualUpdate) {
            console.log(`  ✅ 实际更新成功: ${updateResults.successful} 个`);
            console.log(`  ❌ 实际更新失败: ${updateResults.failed} 个`);
        } else {
            console.log(`  🎭 模拟更新成功: ${updateResults.successful} 个`);
            console.log(`  ❌ 模拟更新失败: ${updateResults.failed} 个`);
            console.log(`  💡 使用 --update-bd-status 参数启用实际BD状态更新`);
        }

        if (updateResults.errors.length > 0) {
            console.log(`  ⚠️ 失败详情:`);
            updateResults.errors.forEach(error => {
                console.log(`    • ${error.cveId}: ${error.error}`);
            });
        }

        return updateResults;
    }

    async updateVulnerabilityStatus(vulnerability, status, comment) {
        try {
            console.log(`    🔄 Updating BD status for ${vulnerability.vulnerabilityName}`);
            console.log(`    📝 Status: ${status}, Comment: ${comment}`);

            // Get the self href from the vulnerability's raw data
            const selfHref = vulnerability._raw?._meta?.href || vulnerability._raw?._links?.self?.href;

            if (!selfHref) {
                console.log(`    ⚠️ No href found for ${vulnerability.vulnerabilityName}, skipping BD update`);
                return false;
            }

            const result = await this.blackDuckClient.updateVulnerabilityStatus(
                selfHref,
                status,
                comment
            );

            return result.success;
        } catch (error) {
            console.error('Error updating BD status:', error.message);
            return false;
        }
    }

    async saveIntegrationResults(data) {
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
        const filename = `nvd-integration-${timestamp}.json`;
        const filepath = path.join(this.reportsDir, filename);

        const report = {
            ...data,
            summary: {
                totalVulnerabilities: data.vulnerabilities.length,
                nvdProcessed: data.nvdResults.length,
                nvdFound: data.nvdResults.filter(r => r.nvdFound).length,
                linuxRelevant: data.analysisResults.filter(r => r.isLinuxRelevant).length,
                markedIgnore: data.analysisResults.filter(r => r.shouldIgnore).length,
                bdUpdatesSuccessful: data.updateResults.successful,
                bdUpdatesFailed: data.updateResults.failed
            }
        };

        fs.writeFileSync(filepath, JSON.stringify(report, null, 2), 'utf8');

        console.log(`📄 Integration results saved: ${filename}`);
        return { filename, filepath, report };
    }

    async generateIntegrationCSV(reportData) {
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
        const filename = `nvd-integration-${timestamp}.csv`;
        const filepath = path.join(this.reportsDir, filename);

        const headers = [
            'CVE-ID',
            'NVD URL',
            'NVD Found',
            'Description',
            'Linux Relevant',
            'Relevance Reason',
            'CPE Count',
            'Linux CPE Count',
            'Should Ignore',
            'BD Update Status',
            'BD Update Time',
            'CVSS V3 Score',
            'CVSS V2 Score',
            'Analysis Time'
        ];

        const csvRows = [headers.join('\t')];

        reportData.analysisResults.forEach(analysis => {
            const nvd = analysis.nvdData || {};
            const bdUpdate = reportData.updateResults.updates.find(u => u.cveId === analysis.cveId);

            const row = [
                analysis.cveId,
                nvd.nvdUrl || '',
                nvd.nvdFound ? '是' : '否',
                (nvd.description || '').substring(0, 100),
                analysis.isLinuxRelevant ? '是' : '否',
                analysis.reason || '',
                nvd.cpeCount || 0,
                nvd.linuxCpeCount || 0,
                analysis.shouldIgnore ? '是' : '否',
                bdUpdate ? bdUpdate.status : (analysis.updateRequired ? '未更新' : '无需更新'),
                bdUpdate ? bdUpdate.timestamp : '',
                nvd.cvssV3Score || '',
                nvd.cvssV2Score || '',
                nvd.analysisTime || new Date().toISOString()
            ];

            csvRows.push(row.map(field => `"${String(field).replace(/"/g, '""')}"`).join('\t'));
        });

        fs.writeFileSync(filepath, csvRows.join('\n'), 'utf8');
        console.log(`📄 Integration CSV saved: ${filename}`);

        return { filename, filepath };
    }
}

module.exports = NVDIntegration;