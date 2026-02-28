const axios = require('axios');
require('dotenv').config();

const baseURL = process.env.BLACKDUCK_URL;
const token = process.env.BLACKDUCK_TOKEN;

console.log('Testing All Black Duck Authentication Methods');
console.log('===========================================');
console.log('Server:', baseURL);
console.log('Token (first 10 chars):', token?.substring(0, 10) + '...');

// Decode the token to get username:password
const decoded = Buffer.from(token, 'base64').toString('utf-8');
const [username, password] = decoded.split(':');

console.log('Decoded credentials:');
console.log('- Username:', username?.substring(0, 8) + '...');
console.log('- Password:', password?.substring(0, 8) + '...');
console.log();

const authMethods = [
    {
        name: 'Method 1: Basic Auth with token',
        headers: {
            'Authorization': `Basic ${token}`,
            'Accept': 'application/json'
        }
    },
    {
        name: 'Method 2: Basic Auth with encoded username:password',
        headers: {
            'Authorization': `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`,
            'Accept': 'application/json'
        }
    },
    {
        name: 'Method 3: Bearer token',
        headers: {
            'Authorization': `Bearer ${token}`,
            'Accept': 'application/json'
        }
    },
    {
        name: 'Method 4: Bearer with decoded token',
        headers: {
            'Authorization': `Bearer ${password}`,
            'Accept': 'application/json'
        }
    },
    {
        name: 'Method 5: X-Auth-Token header',
        headers: {
            'X-Auth-Token': token,
            'Accept': 'application/json'
        }
    },
    {
        name: 'Method 6: Authorization header with token only',
        headers: {
            'Authorization': token,
            'Accept': 'application/json'
        }
    },
    {
        name: 'Method 7: Basic Auth with different encoding',
        headers: {
            'Authorization': `Basic ${Buffer.from(decoded).toString('base64')}`,
            'Accept': 'application/json'
        }
    }
];

async function testAuthMethod(method) {
    console.log(`\n${method.name}`);
    console.log('-'.repeat(method.name.length));

    const endpoints = ['/api/projects', '/api/current-user'];

    for (const endpoint of endpoints) {
        try {
            console.log(`Testing ${endpoint}...`);
            const response = await axios.get(`${baseURL}${endpoint}`, {
                headers: method.headers,
                timeout: 10000,
                params: endpoint === '/api/projects' ? { limit: 1 } : {}
            });

            console.log(`✓ SUCCESS! Status: ${response.status}`);
            console.log(`  Response type: ${typeof response.data}`);
            if (response.data && typeof response.data === 'object') {
                const keys = Object.keys(response.data);
                console.log(`  Response keys: ${keys.slice(0, 5).join(', ')}${keys.length > 5 ? '...' : ''}`);
            }
            return true; // Found working method

        } catch (error) {
            if (error.response) {
                console.log(`✗ HTTP ${error.response.status}: ${error.response.statusText}`);
                if (error.response.data?.errorMessage) {
                    console.log(`  Error: ${error.response.data.errorMessage}`);
                }
            } else {
                console.log(`✗ Network error: ${error.message}`);
            }
        }
    }
    return false;
}

async function runAllTests() {
    for (const method of authMethods) {
        const success = await testAuthMethod(method);
        if (success) {
            console.log(`\n🎉 WORKING AUTHENTICATION METHOD FOUND: ${method.name}`);
            console.log('Headers:', JSON.stringify(method.headers, null, 2));
            break;
        }
    }

    console.log('\n' + '='.repeat(50));
    console.log('Authentication test completed.');
}

runAllTests().catch(console.error);