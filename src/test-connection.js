#!/usr/bin/env node

const BlackDuckClient = require('./blackduck/client');
const chalk = require('chalk');

async function testBlackDuckConnection() {
    console.log(chalk.blue('🔍 BD SCA Auto Remediation - Connection Test'));
    console.log(chalk.blue('================================================'));
    console.log();

    try {
        // Initialize Black Duck client
        console.log(chalk.yellow('Initializing Black Duck client...'));
        const client = new BlackDuckClient();

        console.log(chalk.green('✓ Client initialized successfully'));
        console.log(`  Server: ${client.baseURL}`);
        console.log();

        // Test connection
        console.log(chalk.yellow('Testing connection to Black Duck server...'));
        const connectionResult = await client.testConnection();

        if (connectionResult.success) {
            console.log(chalk.green('✓ Connection successful!'));
            console.log(`  Server: ${connectionResult.server}`);
            if (connectionResult.user) {
                console.log(`  User: ${connectionResult.user.firstName || 'N/A'} ${connectionResult.user.lastName || 'N/A'}`);
                console.log(`  Email: ${connectionResult.user.email || 'N/A'}`);
            }
            console.log();

            // Test basic API calls
            console.log(chalk.yellow('Testing API endpoints...'));

            try {
                // Get projects
                console.log('  → Fetching projects...');
                const projects = await client.getProjects({ limit: 5 });
                console.log(chalk.green(`    ✓ Found ${projects.totalCount || 0} projects`));

                if (projects.items && projects.items.length > 0) {
                    console.log('    📋 Recent projects:');
                    projects.items.slice(0, 3).forEach(project => {
                        console.log(`      • ${project.name} (${project.description || 'No description'})`);
                    });

                    // Test getting vulnerabilities for the first project with versions
                    const firstProject = projects.items[0];
                    try {
                        console.log(chalk.yellow(`    → Testing vulnerability API with project: ${firstProject.name}...`));

                        // First get versions for this project
                        const projectId = firstProject._meta.href.split('/').pop();
                        const versions = await client.getProjectVersions(projectId, { limit: 1 });

                        if (versions.items && versions.items.length > 0) {
                            const firstVersion = versions.items[0];
                            console.log(`      Testing with version: ${firstVersion.versionName}`);

                            // Test the full vulnerability workflow
                            const vulnerabilities = await client.getVulnerabilities(firstProject.name, firstVersion.versionName);
                            console.log(chalk.green(`      ✓ Vulnerability API working! Found ${vulnerabilities.length} vulnerabilities`));
                        } else {
                            console.log(chalk.yellow('      → No versions found for testing vulnerability API'));
                        }
                    } catch (vulnError) {
                        console.log(chalk.yellow(`      ⚠ Vulnerability test failed: ${vulnError.message}`));
                    }
                }
                console.log();

            } catch (apiError) {
                console.log(chalk.yellow(`    ⚠ API test failed: ${apiError.message}`));
            }

            console.log(chalk.green('🎉 Black Duck connection test completed successfully!'));
            console.log(chalk.blue('Your BD SCA Auto Remediation tool is ready to use.'));

        } else {
            console.log(chalk.red('✗ Connection failed'));
        }

    } catch (error) {
        console.log(chalk.red('✗ Connection test failed'));
        console.log(chalk.red(`Error: ${error.message}`));
        console.log();

        // Provide troubleshooting suggestions
        console.log(chalk.yellow('Troubleshooting suggestions:'));
        console.log('  1. Check your .env file configuration');
        console.log('  2. Verify your Black Duck token is valid');
        console.log('  3. Ensure the Black Duck server is accessible');
        console.log('  4. Check your network connection');

        process.exit(1);
    }
}

// Run the test if this script is executed directly
if (require.main === module) {
    testBlackDuckConnection().catch(console.error);
}

module.exports = { testBlackDuckConnection };