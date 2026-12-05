const express = require('express');
const cors = require('cors');
const twilio = require('twilio');
const path = require('path');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(express.json());
app.use(cors());

// Serve frontend files
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/script.js', (req, res) => {
    res.sendFile(path.join(__dirname, 'script.js'));
});

app.get('/style.css', (req, res) => {
    res.sendFile(path.join(__dirname, 'style.css'));
});

// Twilio client
const client = twilio(
    process.env.TWILIO_SID,
    process.env.TWILIO_TOKEN
);

// Test backend connection
app.get('/api/health', (req, res) => {
    res.json({
        status: 'success',
        message: 'Backend connected successfully!'
    });
});

// Send emergency alerts
app.post('/api/alert', async (req, res) => {
    const { contacts, fullMessage } = req.body;

    if (!Array.isArray(contacts) || !fullMessage) {
        return res.status(400).json({
            error: 'Contacts and message are required'
        });
    }

    if (!process.env.TWILIO_SID ||
        !process.env.TWILIO_TOKEN ||
        !process.env.TWILIO_NUMBER) {
        return res.status(500).json({
            error: 'Twilio configuration is missing'
        });
    }

    try {
        const results = await Promise.all(
            contacts.map(contact =>
                client.messages.create({
                    from: process.env.TWILIO_NUMBER,
                    to: contact.phone,
                    body: fullMessage
                })
            )
        );

        res.status(202).json({
            status: 'success',
            message: 'Alerts submitted successfully',
            sent: results.length
        });

    } catch (error) {
        console.error('Twilio error:', error.message);

        res.status(500).json({
            status: 'error',
            message: 'Failed to send alerts'
        });
    }
});

// Start server
app.listen(PORT, () => {
    console.log('Server running at http://localhost:${PORT}');
});