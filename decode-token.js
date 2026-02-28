require('dotenv').config();

const token = process.env.BLACKDUCK_TOKEN;
console.log('Original token:', token);
console.log();

try {
    // Try to decode the base64 token
    const decoded = Buffer.from(token, 'base64').toString('utf-8');
    console.log('Decoded token:', decoded);

    // Check if it's in the format username:password
    if (decoded.includes(':')) {
        const [username, password] = decoded.split(':');
        console.log('Username:', username);
        console.log('Password/API Key:', password);

        // Create proper basic auth header
        const basicAuth = Buffer.from(decoded).toString('base64');
        console.log('Basic Auth Header:', `Basic ${basicAuth}`);
    } else {
        console.log('Token does not appear to be username:password format');
    }
} catch (error) {
    console.log('Failed to decode token:', error.message);
    console.log('Token might already be in correct format');
}