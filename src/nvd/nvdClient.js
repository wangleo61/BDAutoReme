const axios = require('axios');
const fs = require('fs');
const path = require('path');

class NVDClient {
    constructor() {
        this.baseURL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
        this.client = axios.create({
            baseURL: this.baseURL,
            timeout: 30000,
            headers: {
                'Accept': 'application/json',
                'User-Agent': 'BD-SCA-Auto-Remediation/1.0'
            }
        });
        this.reportsDir = path.join(process.cwd(), 'reports');
        this.ensureReportsDirectory();
    }

    ensureReportsDirectory() {
        if (!fs.existsSync(this.reportsDir)) {
            fs.mkdirSync(this.reportsDir, { recursive: true });
        }
    }

    async fetchCVEDetails(cveId) {
        try {
            console.log(`🔍 Fetching NVD details for ${cveId}...`);

            const response = await this.client.get('/', {
                params: {
                    cveId: cveId
                }
            });

            if (response.data && response.data.vulnerabilities && response.data.vulnerabilities.length > 0) {
                const vuln = response.data.vulnerabilities[0];
                const cve = vuln.cve;

                console.log(`✓ Successfully retrieved ${cveId} from NVD`);

                return {
                    cveId: cveId,
                    description: cve.descriptions.find(d => d.lang === 'en')?.value || '',
                    published: cve.published,
                    lastModified: cve.lastModified,
                    cvssV3: cve.metrics?.cvssMetricV31?.[0]?.cvssData || null,
                    cvssV2: cve.metrics?.cvssMetricV2?.[0]?.cvssData || null,
                    configurations: cve.configurations || [],
                    references: cve.references || []
                };
            } else {
                console.log(`⚠️ No data found for ${cveId} in NVD`);
                return null;
            }

        } catch (error) {
            if (error.response?.status === 404) {
                console.log(`⚠️ ${cveId} not found in NVD`);
                return null;
            } else if (error.response?.status === 429) {
                console.log(`⚠️ Rate limited by NVD API, waiting...`);
                await this.sleep(2000);
                return this.fetchCVEDetails(cveId);
            } else {
                console.error(`❌ Error fetching ${cveId}:`, error.message);
                throw error;
            }
        }
    }

    extractCPEInfo(nvdData) {
        const cpeList = [];
        const linuxRelated = {
            isLinuxKernel: false,
            isLinuxRelated: false,
            cpeDetails: []
        };

        if (!nvdData || !nvdData.configurations) {
            return { cpeList: [], linuxRelated };
        }

        nvdData.configurations.forEach(config => {
            if (config.nodes) {
                config.nodes.forEach(node => {
                    if (node.cpeMatch) {
                        node.cpeMatch.forEach(cpe => {
                            const cpeUri = cpe.criteria;
                            cpeList.push(cpeUri);

                            const cpeDetail = {
                                criteria: cpeUri,
                                vulnerable: cpe.vulnerable || false,
                                versionStartIncluding: cpe.versionStartIncluding,
                                versionStartExcluding: cpe.versionStartExcluding,
                                versionEndIncluding: cpe.versionEndIncluding,
                                versionEndExcluding: cpe.versionEndExcluding
                            };

                            linuxRelated.cpeDetails.push(cpeDetail);

                            // Check if it's Linux kernel related
                            if (cpeUri.includes('linux:linux_kernel')) {
                                linuxRelated.isLinuxKernel = true;
                                linuxRelated.isLinuxRelated = true;
                            } else if (cpeUri.includes('linux') ||
                                     cpeUri.includes('ubuntu') ||
                                     cpeUri.includes('debian') ||
                                     cpeUri.includes('redhat') ||
                                     cpeUri.includes('centos') ||
                                     cpeUri.includes('suse')) {
                                linuxRelated.isLinuxRelated = true;
                            }
                        });
                    }
                });
            }
        });

        return {
            cpeList,
            linuxRelated
        };
    }

    checkLinuxRelevance(cpeInfo, nvdData) {
        const result = {
            isLinuxRelevant: false,
            reason: '',
            cpeCount: cpeInfo.cpeList.length,
            linuxCpeCount: 0,
            nonLinuxCpes: []
        };

        if (cpeInfo.cpeList.length === 0) {
            result.reason = '无CPE数据';
            return result;
        }

        // Count Linux-related CPEs
        cpeInfo.linuxRelated.cpeDetails.forEach(cpe => {
            if (cpe.criteria.includes('linux')) {
                result.linuxCpeCount++;
            } else {
                result.nonLinuxCpes.push(cpe.criteria);
            }
        });

        if (cpeInfo.linuxRelated.isLinuxKernel) {
            result.isLinuxRelevant = true;
            result.reason = 'Linux Kernel漏洞';
        } else if (cpeInfo.linuxRelated.isLinuxRelated) {
            result.isLinuxRelevant = true;
            result.reason = 'Linux相关漏洞';
        } else {
            result.isLinuxRelevant = false;
            result.reason = '非Linux漏洞';
        }

        return result;
    }

    generateNVDUrl(cveId) {
        return `https://nvd.nist.gov/vuln/detail/${cveId}`;
    }

    sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    async processCVEBatch(cveList, limit = 10) {
        console.log(`🔍 Starting NVD analysis for ${Math.min(cveList.length, limit)} CVEs...`);

        const results = [];
        const processedCves = cveList.slice(0, limit);

        for (let i = 0; i < processedCves.length; i++) {
            const cveId = processedCves[i];

            try {
                console.log(`📋 Processing ${i + 1}/${processedCves.length}: ${cveId}`);

                // Fetch NVD data
                const nvdData = await this.fetchCVEDetails(cveId);

                if (nvdData) {
                    // Extract CPE information
                    const cpeInfo = this.extractCPEInfo(nvdData);

                    // Check Linux relevance
                    const linuxCheck = this.checkLinuxRelevance(cpeInfo, nvdData);

                    const result = {
                        cveId: cveId,
                        nvdUrl: this.generateNVDUrl(cveId),
                        nvdFound: true,
                        description: nvdData.description.substring(0, 200),
                        published: nvdData.published,
                        lastModified: nvdData.lastModified,
                        cvssV3Score: nvdData.cvssV3?.baseScore || null,
                        cvssV2Score: nvdData.cvssV2?.baseScore || null,
                        cpeList: cpeInfo.cpeList,
                        cpeCount: cpeInfo.cpeList.length,
                        isLinuxRelevant: linuxCheck.isLinuxRelevant,
                        linuxRelevanceReason: linuxCheck.reason,
                        linuxCpeCount: linuxCheck.linuxCpeCount,
                        nonLinuxCpes: linuxCheck.nonLinuxCpes,
                        shouldIgnore: !linuxCheck.isLinuxRelevant,
                        analysisTime: new Date().toISOString()
                    };

                    results.push(result);

                    if (result.shouldIgnore) {
                        console.log(`⚠️  ${cveId}: 标记为忽略 - ${linuxCheck.reason}`);
                    } else {
                        console.log(`✅ ${cveId}: Linux相关 - ${linuxCheck.reason}`);
                    }

                } else {
                    results.push({
                        cveId: cveId,
                        nvdUrl: this.generateNVDUrl(cveId),
                        nvdFound: false,
                        description: 'NVD中未找到数据',
                        shouldIgnore: false,
                        isLinuxRelevant: null,
                        linuxRelevanceReason: 'NVD数据不可用',
                        analysisTime: new Date().toISOString()
                    });
                    console.log(`❌ ${cveId}: NVD中未找到`);
                }

                // Rate limiting: wait between requests
                if (i < processedCves.length - 1) {
                    await this.sleep(1000); // 1 second delay between requests
                }

            } catch (error) {
                console.error(`❌ Error processing ${cveId}:`, error.message);
                results.push({
                    cveId: cveId,
                    nvdUrl: this.generateNVDUrl(cveId),
                    nvdFound: false,
                    error: error.message,
                    shouldIgnore: false,
                    analysisTime: new Date().toISOString()
                });
            }
        }

        return results;
    }

    async saveAnalysisResults(results) {
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
        const filename = `nvd-analysis-${timestamp}.json`;
        const filepath = path.join(this.reportsDir, filename);

        const report = {
            timestamp: new Date().toISOString(),
            totalProcessed: results.length,
            summary: {
                nvdFound: results.filter(r => r.nvdFound).length,
                linuxRelevant: results.filter(r => r.isLinuxRelevant).length,
                shouldIgnore: results.filter(r => r.shouldIgnore).length,
                errors: results.filter(r => r.error).length
            },
            results: results
        };

        fs.writeFileSync(filepath, JSON.stringify(report, null, 2), 'utf8');

        console.log(`📄 Analysis results saved: ${filename}`);
        return { filename, filepath, report };
    }

    async generateAnalysisCSV(results) {
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
        const filename = `nvd-analysis-${timestamp}.csv`;
        const filepath = path.join(this.reportsDir, filename);

        const headers = [
            'CVE-ID',
            'NVD URL',
            'NVD Found',
            'Description',
            'Is Linux Relevant',
            'Linux Relevance Reason',
            'CPE Count',
            'Linux CPE Count',
            'Should Ignore',
            'CVSS V3 Score',
            'CVSS V2 Score',
            'Published Date',
            'Last Modified',
            'Analysis Time'
        ];

        const csvRows = [headers.join('\t')];

        results.forEach(result => {
            const row = [
                result.cveId,
                result.nvdUrl,
                result.nvdFound ? '是' : '否',
                `"${(result.description || '').replace(/"/g, '""')}"`,
                result.isLinuxRelevant === null ? '未知' : (result.isLinuxRelevant ? '是' : '否'),
                result.linuxRelevanceReason || '',
                result.cpeCount || 0,
                result.linuxCpeCount || 0,
                result.shouldIgnore ? '是' : '否',
                result.cvssV3Score || '',
                result.cvssV2Score || '',
                result.published || '',
                result.lastModified || '',
                result.analysisTime || ''
            ];

            csvRows.push(row.join('\t'));
        });

        fs.writeFileSync(filepath, csvRows.join('\n'), 'utf8');

        console.log(`📄 Analysis CSV saved: ${filename}`);
        return { filename, filepath };
    }
}

module.exports = NVDClient;