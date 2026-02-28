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