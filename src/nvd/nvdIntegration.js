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
            const updateResults = await this.updateBDStatusForNonLinux(analysisResults);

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

    async updateBDStatusForNonLinux(analysisResults) {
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
            console.log('ℹ️ No vulnerabilities need status updates');
            return updateResults;
        }

        console.log(`🔄 Updating BD status for ${toUpdate.length} non-Linux CVEs...`);

        for (let i = 0; i < toUpdate.length; i++) {
            const analysis = toUpdate[i];

            try {
                console.log(`  → Updating ${i + 1}/${toUpdate.length}: ${analysis.cveId}`);

                // Call BD API to update status to "Ignore"
                const updateSuccess = await this.updateVulnerabilityStatus(
                    analysis.originalVulnerability,
                    'IGNORED',
                    `Auto-ignored: ${analysis.reason}`
                );

                if (updateSuccess) {
                    updateResults.successful++;
                    updateResults.updates.push({
                        cveId: analysis.cveId,
                        status: 'SUCCESS',
                        reason: analysis.reason,
                        timestamp: new Date().toISOString()
                    });
                    console.log(`    ✅ ${analysis.cveId} marked as ignored`);
                } else {
                    updateResults.failed++;
                    updateResults.errors.push({
                        cveId: analysis.cveId,
                        error: 'Update failed',
                        timestamp: new Date().toISOString()
                    });
                    console.log(`    ❌ Failed to update ${analysis.cveId}`);
                }

                // Rate limiting
                if (i < toUpdate.length - 1) {
                    await new Promise(resolve => setTimeout(resolve, 1000));
                }

            } catch (error) {
                updateResults.failed++;
                updateResults.errors.push({
                    cveId: analysis.cveId,
                    error: error.message,
                    timestamp: new Date().toISOString()
                });
                console.error(`    ❌ Error updating ${analysis.cveId}:`, error.message);
            }
        }

        console.log(`✅ BD status updates complete: ${updateResults.successful} successful, ${updateResults.failed} failed`);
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