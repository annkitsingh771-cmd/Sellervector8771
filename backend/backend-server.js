// backend-server.js - Production Backend for Amazon Ads Automation Tool
// Run with: node backend-server.js

const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const axios = require('axios');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// ============================================
// CONFIGURATION
// ============================================

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-this';

// Amazon SP-API Configuration
const AMAZON_SP_API = {
    clientId: process.env.AMAZON_SP_CLIENT_ID,
    clientSecret: process.env.AMAZON_SP_CLIENT_SECRET,
    redirectUri: process.env.AMAZON_SP_REDIRECT_URI,
    tokenUrl: 'https://api.amazon.com/auth/o2/token',
    authUrl: 'https://sellercentral.amazon.in/apps/authorize/consent'
};

// Amazon Advertising API Configuration
const AMAZON_ADS_API = {
    clientId: process.env.AMAZON_ADS_CLIENT_ID,
    clientSecret: process.env.AMAZON_ADS_CLIENT_SECRET,
    redirectUri: process.env.AMAZON_ADS_REDIRECT_URI,
    tokenUrl: 'https://api.amazon.com/auth/o2/token',
    apiUrl: 'https://advertising-api.amazon.com'
};

// Email Configuration (SendGrid example)
const emailTransporter = nodemailer.createTransport({
    host: 'smtp.sendgrid.net',
    port: 587,
    auth: {
        user: 'apikey',
        pass: process.env.SENDGRID_API_KEY
    }
});

// In-memory storage (use real database in production)
const users = new Map();
const otps = new Map();
const amazonTokens = new Map();

// ============================================
// AUTHENTICATION ENDPOINTS
// ============================================

// Register new user
app.post('/api/auth/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;

        // Validation
        if (!name || !email || !password) {
            return res.status(400).json({ error: 'All fields required' });
        }

        // Email validation
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(email)) {
            return res.status(400).json({ error: 'Invalid email format' });
        }

        // Password validation
        if (password.length < 8) {
            return res.status(400).json({ error: 'Password must be at least 8 characters' });
        }

        // Check if user exists
        if (users.has(email)) {
            return res.status(400).json({ error: 'Email already registered' });
        }

        // Generate OTP
        const otp = Math.floor(100000 + Math.random() * 900000).toString();
        const otpExpiry = Date.now() + 600000; // 10 minutes

        // Store OTP
        otps.set(email, { otp, expiry: otpExpiry, userData: { name, email, password } });

        // Send OTP email
        await emailTransporter.sendMail({
            from: 'noreply@yourapp.com',
            to: email,
            subject: 'Email Verification - Amazon Ads Automation',
            html: `
                <h2>Email Verification</h2>
                <p>Your verification code is: <strong>${otp}</strong></p>
                <p>This code will expire in 10 minutes.</p>
            `
        });

        res.json({ success: true, message: 'OTP sent to email' });
    } catch (error) {
        console.error('Register error:', error);
        res.status(500).json({ error: 'Registration failed' });
    }
});

// Verify OTP and complete registration
app.post('/api/auth/verify-otp', async (req, res) => {
    try {
        const { email, otp } = req.body;

        const stored = otps.get(email);
        if (!stored) {
            return res.status(400).json({ error: 'OTP not found or expired' });
        }

        if (Date.now() > stored.expiry) {
            otps.delete(email);
            return res.status(400).json({ error: 'OTP expired' });
        }

        if (stored.otp !== otp) {
            return res.status(400).json({ error: 'Invalid OTP' });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(stored.userData.password, 10);

        // Create user
        const user = {
            id: Date.now().toString(),
            name: stored.userData.name,
            email: stored.userData.email,
            password: hashedPassword,
            createdAt: new Date().toISOString()
        };

        users.set(email, user);
        otps.delete(email);

        // Generate JWT token
        const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });

        res.json({
            success: true,
            token,
            user: { id: user.id, name: user.name, email: user.email }
        });
    } catch (error) {
        console.error('OTP verification error:', error);
        res.status(500).json({ error: 'Verification failed' });
    }
});

// Resend OTP
app.post('/api/auth/resend-otp', async (req, res) => {
    try {
        const { email } = req.body;

        const stored = otps.get(email);
        if (!stored) {
            return res.status(400).json({ error: 'No pending registration found' });
        }

        // Generate new OTP
        const otp = Math.floor(100000 + Math.random() * 900000).toString();
        const otpExpiry = Date.now() + 600000;

        otps.set(email, { ...stored, otp, expiry: otpExpiry });

        // Send email
        await emailTransporter.sendMail({
            from: 'noreply@yourapp.com',
            to: email,
            subject: 'Email Verification - Amazon Ads Automation',
            html: `
                <h2>Email Verification</h2>
                <p>Your new verification code is: <strong>${otp}</strong></p>
                <p>This code will expire in 10 minutes.</p>
            `
        });

        res.json({ success: true, message: 'OTP resent' });
    } catch (error) {
        console.error('Resend OTP error:', error);
        res.status(500).json({ error: 'Failed to resend OTP' });
    }
});

// Login
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = users.get(email);
        if (!user) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });

        res.json({
            success: true,
            token,
            user: { id: user.id, name: user.name, email: user.email }
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Login failed' });
    }
});

// ============================================
// MIDDLEWARE
// ============================================

// JWT Authentication Middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ error: 'Access token required' });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ error: 'Invalid token' });
        }
        req.user = user;
        next();
    });
};

// ============================================
// AMAZON SP-API ENDPOINTS
// ============================================

// Exchange authorization code for access token
app.post('/api/amazon/sp-api/token', authenticateToken, async (req, res) => {
    try {
        const { code, spapi_oauth_code } = req.body;
        const authCode = code || spapi_oauth_code;

        if (!authCode) {
            return res.status(400).json({ error: 'Authorization code required' });
        }

        // Exchange code for token
        const response = await axios.post(AMAZON_SP_API.tokenUrl, {
            grant_type: 'authorization_code',
            code: authCode,
            redirect_uri: AMAZON_SP_API.redirectUri,
            client_id: AMAZON_SP_API.clientId,
            client_secret: AMAZON_SP_API.clientSecret
        });

        const tokens = {
            accessToken: response.data.access_token,
            refreshToken: response.data.refresh_token,
            expiresIn: response.data.expires_in,
            tokenType: response.data.token_type,
            connectedAt: new Date().toISOString()
        };

        // Store tokens securely
        const userTokens = amazonTokens.get(req.user.email) || {};
        userTokens.spApi = tokens;
        amazonTokens.set(req.user.email, userTokens);

        res.json({ success: true, message: 'SP-API connected successfully' });
    } catch (error) {
        console.error('SP-API token error:', error.response?.data || error.message);
        res.status(500).json({ error: 'Failed to connect SP-API' });
    }
});

// ============================================
// AMAZON ADVERTISING API ENDPOINTS
// ============================================

// Exchange authorization code for access token
app.post('/api/amazon/ads-api/token', authenticateToken, async (req, res) => {
    try {
        const { code } = req.body;

        if (!code) {
            return res.status(400).json({ error: 'Authorization code required' });
        }

        const response = await axios.post(AMAZON_ADS_API.tokenUrl, {
            grant_type: 'authorization_code',
            code: code,
            redirect_uri: AMAZON_ADS_API.redirectUri,
            client_id: AMAZON_ADS_API.clientId,
            client_secret: AMAZON_ADS_API.clientSecret
        });

        const tokens = {
            accessToken: response.data.access_token,
            refreshToken: response.data.refresh_token,
            expiresIn: response.data.expires_in,
            tokenType: response.data.token_type,
            connectedAt: new Date().toISOString()
        };

        const userTokens = amazonTokens.get(req.user.email) || {};
        userTokens.adsApi = tokens;
        amazonTokens.set(req.user.email, userTokens);

        res.json({ success: true, message: 'Ads API connected successfully' });
    } catch (error) {
        console.error('Ads API token error:', error.response?.data || error.message);
        res.status(500).json({ error: 'Failed to connect Ads API' });
    }
});

// Get campaigns data
app.get('/api/amazon/campaigns', authenticateToken, async (req, res) => {
    try {
        const userTokens = amazonTokens.get(req.user.email);
        
        if (!userTokens?.adsApi) {
            return res.status(400).json({ error: 'Ads API not connected' });
        }

        // Fetch campaigns from Amazon Advertising API
        const response = await axios.get(`${AMAZON_ADS_API.apiUrl}/v2/campaigns`, {
            headers: {
                'Authorization': `Bearer ${userTokens.adsApi.accessToken}`,
                'Amazon-Advertising-API-ClientId': AMAZON_ADS_API.clientId,
                'Content-Type': 'application/json'
            }
        });

        res.json({ success: true, campaigns: response.data });
    } catch (error) {
        console.error('Get campaigns error:', error.response?.data || error.message);
        res.status(500).json({ error: 'Failed to fetch campaigns' });
    }
});

// Get keyword performance
app.get('/api/amazon/keywords', authenticateToken, async (req, res) => {
    try {
        const userTokens = amazonTokens.get(req.user.email);
        
        if (!userTokens?.adsApi) {
            return res.status(400).json({ error: 'Ads API not connected' });
        }

        const { startDate, endDate } = req.query;

        // Fetch keyword metrics
        const response = await axios.post(
            `${AMAZON_ADS_API.apiUrl}/v2/keywords/report`,
            {
                reportDate: startDate || new Date().toISOString().split('T')[0],
                metrics: 'impressions,clicks,cost,purchases,sales'
            },
            {
                headers: {
                    'Authorization': `Bearer ${userTokens.adsApi.accessToken}`,
                    'Amazon-Advertising-API-ClientId': AMAZON_ADS_API.clientId,
                    'Content-Type': 'application/json'
                }
            }
        );

        res.json({ success: true, keywords: response.data });
    } catch (error) {
        console.error('Get keywords error:', error.response?.data || error.message);
        res.status(500).json({ error: 'Failed to fetch keywords' });
    }
});

// ============================================
// OPTIMIZATION ENDPOINTS
// ============================================

// Apply optimization rules
app.post('/api/optimize/apply', authenticateToken, async (req, res) => {
    try {
        const { rules, thresholds } = req.body;
        const userTokens = amazonTokens.get(req.user.email);

        if (!userTokens?.adsApi) {
            return res.status(400).json({ error: 'Ads API not connected' });
        }

        const results = {
            negativeKeywords: [],
            bidAdjustments: [],
            pausedCampaigns: []
        };

        // Rule 1: High clicks, no orders → Add to negative
        if (rules.highClicksNoOrders) {
            const keywords = await getKeywordData(userTokens.adsApi.accessToken);
            
            for (const keyword of keywords) {
                if (keyword.clicks >= thresholds.clickThreshold && keyword.orders === 0) {
                    // Add to negative keywords
                    await addNegativeKeyword(userTokens.adsApi.accessToken, keyword.id);
                    results.negativeKeywords.push(keyword.text);
                }
            }
        }

        // Rule 2: High ACoS → Reduce bid
        if (rules.highAcos) {
            const keywords = await getKeywordData(userTokens.adsApi.accessToken);
            
            for (const keyword of keywords) {
                const acos = (keyword.spend / keyword.sales) * 100;
                if (acos > thresholds.acosThreshold) {
                    const newBid = keyword.bid * 0.85; // Reduce by 15%
                    await updateKeywordBid(userTokens.adsApi.accessToken, keyword.id, newBid);
                    results.bidAdjustments.push({ keyword: keyword.text, oldBid: keyword.bid, newBid });
                }
            }
        }

        // More rules can be added here...

        res.json({ success: true, results });
    } catch (error) {
        console.error('Optimization error:', error);
        res.status(500).json({ error: 'Optimization failed' });
    }
});

// ============================================
// HELPER FUNCTIONS
// ============================================

async function getKeywordData(accessToken) {
    // Fetch keyword data from Amazon API
    // This is a placeholder - implement actual API call
    return [];
}

async function addNegativeKeyword(accessToken, keywordId) {
    // Add keyword to negative list via Amazon API
    // Placeholder - implement actual API call
    return true;
}

async function updateKeywordBid(accessToken, keywordId, newBid) {
    // Update keyword bid via Amazon API
    // Placeholder - implement actual API call
    return true;
}

// ============================================
// MERCHANT TOKEN ENDPOINT
// ============================================

app.post('/api/amazon/merchant-token', authenticateToken, async (req, res) => {
    try {
        const { merchantId, authToken, marketplaceId } = req.body;

        if (!merchantId || !authToken || !marketplaceId) {
            return res.status(400).json({ error: 'All fields required' });
        }

        // Store merchant credentials (encrypt in production!)
        const userTokens = amazonTokens.get(req.user.email) || {};
        userTokens.merchant = {
            merchantId,
            authToken,
            marketplaceId,
            connectedAt: new Date().toISOString()
        };
        amazonTokens.set(req.user.email, userTokens);

        res.json({ success: true, message: 'Merchant token saved successfully' });
    } catch (error) {
        console.error('Merchant token error:', error);
        res.status(500).json({ error: 'Failed to save merchant token' });
    }
});

// ============================================
// START SERVER
// ============================================

app.listen(PORT, () => {
    console.log(`✅ Server running on port ${PORT}`);
    console.log(`📝 API endpoints available at http://localhost:${PORT}/api`);
    console.log('');
    console.log('Available endpoints:');
    console.log('  POST /api/auth/register');
    console.log('  POST /api/auth/verify-otp');
    console.log('  POST /api/auth/resend-otp');
    console.log('  POST /api/auth/login');
    console.log('  POST /api/amazon/sp-api/token');
    console.log('  POST /api/amazon/ads-api/token');
    console.log('  GET  /api/amazon/campaigns');
    console.log('  GET  /api/amazon/keywords');
    console.log('  POST /api/optimize/apply');
    console.log('  POST /api/amazon/merchant-token');
});

module.exports = app;
