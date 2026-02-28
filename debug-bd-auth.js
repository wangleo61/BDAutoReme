const axios = require('axios');
require('dotenv').config();

const baseURL = process.env.BLACKDUCK_URL;
const token = process.env.BLACKDUCK_TOKEN;

console.log('Debug Black Duck Authentication');
console.log('================================');
console.log('Server:', baseURL);
console.log('Token (first 10 chars):', token?.substring(0, 10) + '...');
console.log();

async function testEndpoint(description, headers, endpoint = '/api/current-user') {
    console.log(`Testing: ${description}`);
    console.log(`Headers:`, JSON.stringify(headers, null, 2));

    try {
        const response = await axios.get(`${baseURL}${endpoint}`, {
            headers,
            timeout: 10000
        });
        console.log(`✓ Success! Status: ${response.status}`);
        console.log('Response data:', JSON.stringify(response.data, null, 2));
        return true;
    } catch (error) {
        console.log(`✗ Failed! Status: ${error.response?.status || 'Network Error'}`);
        if (error.response?.data) {
            console.log('Error details:', JSON.stringify(error.response.data, null, 2));
        } else {
            console.log('Error message:', error.message);
        }
        return false;
    }
}

async function runTests() {
    // Test 1: Bearer token
    await testEndpoint('Bearer Token', {
        'Authorization': `Bearer ${token}`,
        'Accept': 'application/json',
        'Content-Type': 'application/json'
    });
    console.log();

    // Test 2: Basic auth with token as username
    await testEndpoint('Basic Auth (token as username)', {
        'Authorization': `Basic ${Buffer.from(token + ':').toString('base64')}`,
        'Accept': 'application/json',
        'Content-Type': 'application/json'
    });
    console.log();

    // Test 3: X-Auth-Token header
    await testEndpoint('X-Auth-Token Header', {
        'X-Auth-Token': token,
        'Accept': 'application/json',
        'Content-Type': 'application/json'
    });
    console.log();

    // Test 4: Check server health without auth
    await testEndpoint('Server Health Check (no auth)', {
        'Accept': 'application/json'
    }, '/api/health-checks/liveness');
    console.log();

    // Test 5: Check API root without auth
    await testEndpoint('API Root (no auth)', {
        'Accept': 'application/json'
    }, '/api');
    console.log();
}

runTests().catch(console.error);