require('dotenv').config();
const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const ExcelJS = require('exceljs');

const app = express();

// ==========================================
// MIDDLEWARE CONFIGURATION
// ==========================================
app.use(express.json());
app.use(cors());

// Secret Keys (Fallback defaults if .env isn't loaded)
const JWT_SECRET = process.env.JWT_SECRET || 'your_jwt_secret_key_change_in_production';
const ADMIN_SECRET_KEY = process.env.ADMIN_SECRET_KEY || 'GREENVOICE2026';

// ==========================================
// MYSQL CONNECTION POOL
// ==========================================
const db = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD !== undefined ? process.env.DB_PASSWORD : '',
    database: process.env.DB_NAME || 'green_voice_db',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// Test MySQL Database Connection
db.getConnection((err, connection) => {
    if (err) {
        console.error('❌ Database connection failed:', err.message);
        return;
    }
    console.log('✅ Connected to MySQL Database (green_voice_db)');
    connection.release();
});

// ==========================================
// INITIALIZE DATABASE TABLES
// ==========================================

// 1. Users Table
db.query(`
    CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(100) NOT NULL,
        email VARCHAR(255) NOT NULL UNIQUE,
        password VARCHAR(255) NOT NULL,
        role ENUM('user', 'admin') DEFAULT 'user',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
`, (err) => {
    if (err) console.error('❌ Error initializing users table:', err.message);
});

// 2. Donations Table (Matches fields used by donate.html and dashboard.html)
db.query(`
    CREATE TABLE IF NOT EXISTS donations (
        id INT AUTO_INCREMENT PRIMARY KEY,
        transaction_id VARCHAR(100) UNIQUE,
        email VARCHAR(255) NOT NULL,
        amount DECIMAL(10, 2) NOT NULL,
        mode VARCHAR(50) DEFAULT 'one-time',
        date VARCHAR(100),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
`, (err) => {
    if (err) console.error('❌ Error initializing donations table:', err.message);
});

// ==========================================
// AUTHENTICATION ROUTES
// ==========================================

// 1. Regular User Signup
app.post('/api/auth/signup', async (req, res) => {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
        return res.status(400).json({ error: 'Please fill in all required fields.' });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const query = 'INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, "user")';

        db.query(query, [name, email, hashedPassword], (err, result) => {
            if (err) {
                if (err.code === 'ER_DUP_ENTRY') {
                    return res.status(400).json({ error: 'An account with this email already exists.' });
                }
                return res.status(500).json({ error: 'Database error during registration.' });
            }
            res.status(201).json({ message: 'User account created successfully!' });
        });
    } catch (err) {
        res.status(500).json({ error: 'Server error during signup.' });
    }
});

// 2. Admin Signup (Requires NGO Secret Key)
app.post('/api/admin/signup', async (req, res) => {
    const { name, email, password, adminSecret } = req.body;

    if (!name || !email || !password || !adminSecret) {
        return res.status(400).json({ error: 'Please fill in all required fields.' });
    }

    if (adminSecret !== ADMIN_SECRET_KEY) {
        return res.status(403).json({ error: 'Invalid NGO Security Key.' });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const query = 'INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, "admin")';

        db.query(query, [name, email, hashedPassword], (err, result) => {
            if (err) {
                if (err.code === 'ER_DUP_ENTRY') {
                    return res.status(400).json({ error: 'An account with this email already exists.' });
                }
                return res.status(500).json({ error: 'Database error during admin registration.' });
            }
            res.status(201).json({ message: 'Admin account registered successfully!' });
        });
    } catch (err) {
        res.status(500).json({ error: 'Server error during registration.' });
    }
});

// 3. Supporter Login
app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required.' });
    }

    const query = 'SELECT * FROM users WHERE email = ?';
    db.query(query, [email], async (err, results) => {
        if (err || results.length === 0) {
            return res.status(401).json({ error: 'Invalid email or password.' });
        }

        const user = results[0];
        const isMatch = await bcrypt.compare(password, user.password);

        if (!isMatch) {
            return res.status(401).json({ error: 'Invalid email or password.' });
        }

        const token = jwt.sign(
            { id: user.id, email: user.email, name: user.name, role: user.role },
            JWT_SECRET,
            { expiresIn: '7d' }
        );

        res.json({
            message: 'Login successful',
            token,
            user: { id: user.id, name: user.name, email: user.email, role: user.role }
        });
    });
});

// 4. Admin Login
app.post('/api/admin/login', (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required.' });
    }

    const query = 'SELECT * FROM users WHERE email = ? AND role = "admin"';
    db.query(query, [email], async (err, results) => {
        if (err || results.length === 0) {
            return res.status(401).json({ error: 'Invalid admin credentials or unauthorized account.' });
        }

        const admin = results[0];
        const isMatch = await bcrypt.compare(password, admin.password);

        if (!isMatch) {
            return res.status(401).json({ error: 'Invalid email or password.' });
        }

        const token = jwt.sign(
            { id: admin.id, email: admin.email, name: admin.name, role: admin.role },
            JWT_SECRET,
            { expiresIn: '8h' }
        );

        res.json({
            message: 'Admin login successful',
            token,
            admin: { id: admin.id, name: admin.name, email: admin.email, role: admin.role }
        });
    });
});

// ==========================================
// DONATION ENDPOINTS
// ==========================================

// 1. Fetch All Donations for Dashboard
app.get('/api/donations', (req, res) => {
    const query = 'SELECT * FROM donations ORDER BY created_at DESC';
    db.query(query, (err, results) => {
        if (err) {
            console.error('❌ Error fetching donations:', err.message);
            return res.status(500).json({ error: 'Failed to fetch donations.' });
        }
        res.json(results);
    });
});

// 2. Record New Donation
app.post('/api/donations', (req, res) => {
    const { email, amount, mode, date, transaction_id } = req.body;

    if (!email || !amount) {
        return res.status(400).json({ error: 'Email and amount are required.' });
    }

    const donationDate = date || new Date().toLocaleString('en-IN');
    const billingMode = mode || 'one-time';
    const txnId = transaction_id || `TXN_${Date.now()}`;

    const query = 'INSERT INTO donations (transaction_id, email, amount, mode, date) VALUES (?, ?, ?, ?, ?)';
    db.query(query, [txnId, email, amount, billingMode, donationDate], (err, result) => {
        if (err) {
            console.error('❌ MySQL Insert Error:', err);
            return res.status(500).json({ error: 'Failed to record donation.', details: err.message });
        }
        res.status(201).json({
            message: 'Donation recorded successfully!',
            id: result.insertId,
            transaction_id: txnId
        });
    });
});

// 3. Export Excel Spreadsheet (.xlsx)
app.get('/api/admin/download-donations', (req, res) => {
    const query = 'SELECT * FROM donations ORDER BY created_at DESC';
    db.query(query, async (err, results) => {
        if (err) {
            console.error('❌ Export fetch error:', err.message);
            return res.status(500).send('Failed to fetch donations for spreadsheet generation.');
        }

        try {
            const workbook = new ExcelJS.Workbook();
            const worksheet = workbook.addWorksheet('Donations Ledger');

            worksheet.columns = [
                { header: 'DB ID', key: 'id', width: 10 },
                { header: 'Transaction ID', key: 'transaction_id', width: 25 },
                { header: 'Date & Time', key: 'date', width: 25 },
                { header: 'Donor Email', key: 'email', width: 30 },
                { header: 'Billing Mode', key: 'mode', width: 15 },
                { header: 'Amount (INR)', key: 'amount', width: 18 }
            ];

            // Header Row Styling
            const headerRow = worksheet.getRow(1);
            headerRow.font = { bold: true, color: { argb: 'FFFFFF' }, size: 11 };
            headerRow.fill = {
                type: 'pattern',
                pattern: 'solid',
                fgColor: { argb: '0B291B' } // Dark Eco Forest Green
            };

            results.forEach((row) => {
                worksheet.addRow({
                    id: row.id,
                    transaction_id: row.transaction_id || `#${row.id}`,
                    date: row.date || new Date(row.created_at).toLocaleString('en-IN'),
                    email: row.email,
                    mode: row.mode || 'one-time',
                    amount: `₹${parseFloat(row.amount).toLocaleString('en-IN')}`
                });
            });

            res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
            res.setHeader('Content-Disposition', 'attachment; filename="GreenVoice_Donations_Ledger.xlsx"');

            await workbook.xlsx.write(res);
            res.end();
        } catch (excelErr) {
            console.error('❌ Excel Generation Error:', excelErr);
            res.status(500).send('Error generating Excel spreadsheet.');
        }
    });
});

// 4. Wipe Test Donations Table
app.delete('/api/donations', (req, res) => {
    const query = 'TRUNCATE TABLE donations';
    db.query(query, (err) => {
        if (err) {
            console.error('❌ Clear DB Error:', err.message);
            return res.status(500).json({ error: 'Failed to wipe database records.' });
        }
        res.json({ message: 'All donation records cleared successfully.' });
    });
});

// ==========================================
// START EXPRESS SERVER
// ==========================================
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`🚀 Green Voice Global backend running at http://localhost:${PORT}`);
});