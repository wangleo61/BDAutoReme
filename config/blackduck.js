const dotenv = require('dotenv');

// Load environment variables
dotenv.config();

const blackduckConfig = {
    // Black Duck server configuration
    server: {
        url: process.env.BLACKDUCK_URL || 'https://sca.field-test.blackduck.com',
        token: process.env.BLACKDUCK_TOKEN,
        timeout: parseInt(process.env.BLACKDUCK_TIMEOUT) || 30000,
        retries: parseInt(process.env.BLACKDUCK_RETRIES) || 3
    },

    // API endpoints
    endpoints: {
        projects: '/api/projects',
        versions: '/api/versions',
        vulnerabilities: '/api/vulnerabilities',
        components: '/api/components',
        policies: '/api/policy-violations',
        scans: '/api/scans'
    },

    // Remediation settings
    remediation: {
        autoApply: process.env.AUTO_APPLY === 'true',
        maxConcurrent: parseInt(process.env.MAX_CONCURRENT_REMEDIATIONS) || 5,
        supportedTypes: ['VULNERABILITY', 'POLICY_VIOLATION', 'LICENSE_ISSUE'],
        severity: {
            critical: 5,
            high: 4,
            medium: 3,
            low: 2,
            info: 1
        }
    },

    // Logging configuration
    logging: {
        level: process.env.LOG_LEVEL || 'info',
        enableAuditLog: true,
        auditLogPath: './logs/audit.log'
    },

    // Notification settings
    notifications: {
        slack: {
            enabled: !!process.env.SLACK_WEBHOOK_URL,
            webhookUrl: process.env.SLACK_WEBHOOK_URL
        },
        email: {
            enabled: process.env.EMAIL_NOTIFICATIONS === 'true',
            smtpConfig: {
                host: process.env.SMTP_HOST,
                port: parseInt(process.env.SMTP_PORT) || 587,
                secure: process.env.SMTP_SECURE === 'true',
                auth: {
                    user: process.env.SMTP_USER,
                    pass: process.env.SMTP_PASS
                }
            }
        }
    },

    // Validation
    validate() {
        if (!this.server.url) {
            throw new Error('BLACKDUCK_URL is required');
        }
        if (!this.server.token) {
            throw new Error('BLACKDUCK_TOKEN is required');
        }
        if (!this.server.url.startsWith('http')) {
            throw new Error('BLACKDUCK_URL must be a valid HTTP/HTTPS URL');
        }
        return true;
    }
};

module.exports = blackduckConfig;