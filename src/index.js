#!/usr/bin/env node

const { program } = require('commander');
const chalk = require('chalk');
require('dotenv').config();

const BlackDuckClient = require('./blackduck/client');
const RemediationEngine = require('./remediation/engine');
const ReportGenerator = require('./reporting/generator');
const { testBlackDuckConnection } = require('./test-connection');

program
  .name('bd-sca-remediation')
  .description('Black Duck SCA Auto Remediation Tool')
  .version('1.0.0');

program
  .command('scan')
  .description('Scan for vulnerabilities and generate remediation plan')
  .option('-p, --project <project>', 'Black Duck project name')
  .option('-v, --version <version>', 'Black Duck project version')
  .option('--dry-run', 'Generate remediation plan without applying changes')
  .option('--csv-only', 'Generate only CSV reports (no remediation)')
  .option('--format <format>', 'Output format: all, json, html, csv', 'all')
  .action(async (options) => {
    try {
      console.log(chalk.blue('🔍 Starting Black Duck SCA Auto Remediation...'));

      const client = new BlackDuckClient();

      console.log(chalk.yellow('📡 Fetching vulnerability data...'));
      const vulnerabilities = await client.getVulnerabilities(options.project, options.version);

      console.log(chalk.yellow('🔧 Generating remediation plan...'));
      const engine = new RemediationEngine();
      const plan = await engine.generatePlan(vulnerabilities);

      console.log(chalk.yellow('📊 Creating report...'));
      const reporter = new ReportGenerator();
      await reporter.generate(plan, vulnerabilities);

      if (options.dryRun) {
        console.log(chalk.green('✅ Dry run completed. Check reports/ directory for remediation plan.'));
      } else {
        console.log(chalk.yellow('🚀 Applying remediation...'));
        await engine.applyRemediation(plan);
        console.log(chalk.green('✅ Remediation completed successfully!'));
      }

    } catch (error) {
      console.error(chalk.red('❌ Error:'), error.message);
      process.exit(1);
    }
  });

program
  .command('export')
  .description('Export vulnerability data to CSV format')
  .option('-p, --project <project>', 'Black Duck project name')
  .option('-v, --version <version>', 'Black Duck project version')
  .option('--summary', 'Generate summary CSV only')
  .option('--analysis', 'Generate vulnerability analysis CSV with Linux Kernel 5.15 impact assessment')
  .action(async (options) => {
    if (!options.project) {
      console.error(chalk.red('❌ Error: Project name is required'));
      console.log(chalk.yellow('Usage: npm run start -- export -p "ProjectName" -v "VersionName"'));
      process.exit(1);
    }

    try {
      console.log(chalk.blue('📋 Starting Black Duck CSV Export...'));

      const client = new BlackDuckClient();
      const CSVGenerator = require('./reporting/csvGenerator');
      const csvGenerator = new CSVGenerator();

      console.log(chalk.yellow('📡 Fetching vulnerability data...'));
      const vulnerabilities = await client.getVulnerabilities(options.project, options.version);

      if (options.summary) {
        console.log(chalk.yellow('📊 Generating summary CSV report...'));
        const summaryResult = await csvGenerator.generateSummaryCSV(vulnerabilities);
        console.log(chalk.green('✅ Summary CSV export completed!'));
        console.log(chalk.blue(`📄 File: ${summaryResult.filename}`));
      } else if (options.analysis) {
        console.log(chalk.yellow('🔍 Generating vulnerability analysis CSV with Linux Kernel 5.15 impact assessment...'));
        const analysisResult = await csvGenerator.generateAnalysisCSV(vulnerabilities);
        console.log(chalk.green('✅ Vulnerability analysis CSV export completed!'));
        console.log(chalk.blue('📄 Generated files:'));
        console.log(chalk.blue(`  • Analysis Report: ${analysisResult.filename}`));
        console.log(chalk.blue(`  • Linux Kernel 5.15 affected: ${analysisResult.statistics.affected515}`));
        console.log(chalk.blue(`  • Total vulnerabilities: ${vulnerabilities.length}`));
      } else {
        console.log(chalk.yellow('📊 Generating detailed CSV report with all CVE information...'));
        const csvResult = await csvGenerator.generateCSV(vulnerabilities);
        console.log(chalk.yellow('📊 Generating summary CSV report...'));
        const summaryResult = await csvGenerator.generateSummaryCSV(vulnerabilities);

        console.log(chalk.green('✅ CSV export completed!'));
        console.log(chalk.blue('📄 Generated files:'));
        console.log(chalk.blue(`  • Detailed: ${csvResult.filename}`));
        console.log(chalk.blue(`  • Summary: ${summaryResult.filename}`));
        console.log(chalk.blue(`  • Total vulnerabilities: ${vulnerabilities.length}`));
      }

    } catch (error) {
      console.error(chalk.red('❌ Error:'), error.message);
      process.exit(1);
    }
  });

program
  .command('test')
  .description('Test connection to Black Duck server')
  .action(async () => {
    await testBlackDuckConnection();
  });

program
  .command('nvd-process')
  .description('Process CVEs with NVD integration and update BD SCA status')
  .option('-p, --project <project>', 'Black Duck project name')
  .option('-v, --version <version>', 'Black Duck project version')
  .option('-l, --limit <limit>', 'Limit number of CVEs to process', '10')
  .option('--severity <severities>', 'Filter by severity (comma-separated: CRITICAL,HIGH,MEDIUM,LOW)')
  .option('--cvss-min <score>', 'Minimum CVSS score filter')
  .option('--cvss-max <score>', 'Maximum CVSS score filter')
  .option('--cve-pattern <pattern>', 'CVE ID pattern filter (regex)')
  .option('--source <sources>', 'Filter by source (comma-separated: NVD,BDSA)')
  .option('--component-pattern <pattern>', 'Component name pattern filter (regex)')
  .option('--version-pattern <pattern>', 'Component version pattern filter (regex)')
  .option('--remediation-status <statuses>', 'Filter by remediation status (comma-separated: IGNORED,NEW,etc)')
  .option('--cve-only', 'Filter only CVE vulnerabilities (exclude BDSA, etc)')
  .option('--update-bd-status', 'Actually update BD SCA status for non-Linux CVEs (default: dry-run)')
  .option('--dry-run', 'Simulate BD status updates without making actual changes (default)')
  .action(async (options) => {
    if (!options.project) {
      console.error(chalk.red('❌ Error: Project name is required'));
      console.log(chalk.yellow('Usage: npm run start -- nvd-process -p "ProjectName" -v "VersionName" -l 10'));
      console.log(chalk.yellow('Filter examples:'));
      console.log(chalk.yellow('  --severity CRITICAL,HIGH'));
      console.log(chalk.yellow('  --cvss-min 7.0 --cvss-max 10.0'));
      console.log(chalk.yellow('  --cve-pattern "CVE-202[1-2].*"'));
      console.log(chalk.yellow('  --source NVD --cve-only'));
      process.exit(1);
    }

    try {
      console.log(chalk.blue('🚀 Starting NVD Integration Process...'));
      console.log(chalk.blue(`📋 Project: ${options.project}`));
      console.log(chalk.blue(`📦 Version: ${options.version || 'latest'}`));
      console.log(chalk.blue(`🔢 CVE Limit: ${options.limit}`));

      // Build filter criteria from options
      const filterCriteria = {};

      if (options.severity) {
        filterCriteria.severity = options.severity.split(',').map(s => s.trim());
        console.log(chalk.blue(`🔍 Severity filter: [${filterCriteria.severity.join(', ')}]`));
      }

      if (options.cvssMin) {
        filterCriteria.cvssMin = parseFloat(options.cvssMin);
        console.log(chalk.blue(`🔍 CVSS minimum: ${filterCriteria.cvssMin}`));
      }

      if (options.cvssMax) {
        filterCriteria.cvssMax = parseFloat(options.cvssMax);
        console.log(chalk.blue(`🔍 CVSS maximum: ${filterCriteria.cvssMax}`));
      }

      if (options.cvePattern) {
        filterCriteria.cvePattern = options.cvePattern;
        console.log(chalk.blue(`🔍 CVE pattern: ${filterCriteria.cvePattern}`));
      }

      if (options.source) {
        filterCriteria.source = options.source.split(',').map(s => s.trim());
        console.log(chalk.blue(`🔍 Source filter: [${filterCriteria.source.join(', ')}]`));
      }

      if (options.componentPattern) {
        filterCriteria.projectPattern = options.componentPattern;
        console.log(chalk.blue(`🔍 Component pattern: ${filterCriteria.projectPattern}`));
      }

      if (options.versionPattern) {
        filterCriteria.versionPattern = options.versionPattern;
        console.log(chalk.blue(`🔍 Version pattern: ${filterCriteria.versionPattern}`));
      }

      if (options.remediationStatus) {
        filterCriteria.remediationStatus = options.remediationStatus.split(',').map(s => s.trim());
        console.log(chalk.blue(`🔍 Remediation status: [${filterCriteria.remediationStatus.join(', ')}]`));
      }

      if (options.cveOnly) {
        filterCriteria.cveOnly = true;
        console.log(chalk.blue(`🔍 CVE-only filter: enabled`));
      }

      // BD状态更新选项
      const updateBDStatus = options.updateBdStatus && !options.dryRun;
      if (options.updateBdStatus) {
        console.log(chalk.yellow(`🔄 BD状态更新: 启用 - 将实际更新非Linux CVE状态`));
      } else {
        console.log(chalk.blue(`🔄 BD状态更新: 模拟模式 (使用 --update-bd-status 启用实际更新)`));
      }

      const NVDIntegration = require('./nvd/nvdIntegration');
      const integration = new NVDIntegration();

      const result = await integration.processVulnerabilitiesWithNVD(
        options.project,
        options.version,
        parseInt(options.limit),
        {
          filterCriteria,
          updateBDStatus: updateBDStatus
        }
      );

      // Generate CSV report
      console.log(chalk.yellow('📊 Generating integration CSV report...'));
      const csvResult = await integration.generateIntegrationCSV(result.report);

      console.log(chalk.green('🎉 NVD Integration Process Completed Successfully!'));
      console.log(chalk.blue('📄 Generated files:'));
      console.log(chalk.blue(`  • JSON Report: ${result.filename}`));
      console.log(chalk.blue(`  • CSV Report: ${csvResult.filename}`));

    } catch (error) {
      console.error(chalk.red('❌ Error in NVD integration:'), error.message);
      process.exit(1);
    }
  });

program
  .command('config')
  .description('Configure Black Duck connection and remediation settings')
  .action(() => {
    console.log(chalk.blue('⚙️  Configuration setup coming soon...'));
    console.log(chalk.yellow('For now, please set these environment variables:'));
    console.log('  BLACKDUCK_URL=https://your-blackduck-instance.com');
    console.log('  BLACKDUCK_TOKEN=your-api-token');
  });

if (require.main === module) {
  program.parse(process.argv);
}

module.exports = program;