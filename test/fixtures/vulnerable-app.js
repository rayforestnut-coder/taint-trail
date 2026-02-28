// Test fixture: Known vulnerable patterns that taint-trail SHOULD detect
const express = require('express');
const router = express.Router();
const { exec } = require('child_process');
const fs = require('fs');

// ── SHOULD DETECT: ReDoS ────────────────────────────────────────────────
router.get('/search', (req, res) => {
    const searchRegex = new RegExp(req.query.search, 'i');  // ReDoS!
    const results = data.filter(d => searchRegex.test(d.name));
    res.json(results);
});

// ── SHOULD DETECT: Command Injection ────────────────────────────────────
router.post('/convert', (req, res) => {
    const { filename } = req.body;
    exec(`convert ${filename} output.pdf`, (err, stdout) => {  // Command injection!
        res.json({ success: !err });
    });
});

// ── SHOULD DETECT: Path Traversal ───────────────────────────────────────
router.get('/download', (req, res) => {
    const filePath = req.query.path;
    fs.readFile(filePath, (err, data) => {  // Path traversal!
        if (err) return res.status(404).json({ error: 'Not found' });
        res.send(data);
    });
});

// ── SHOULD DETECT: Eval injection ───────────────────────────────────────
router.post('/calculate', (req, res) => {
    const { expression } = req.body;
    const result = eval(expression);  // Code injection!
    res.json({ result });
});

// ── SHOULD DETECT: XSS (reflected in HTML context) ─────────────────────
router.get('/greet', (req, res) => {
    const name = req.query.name;
    res.send(`<h1>Hello ${name}</h1>`);  // Reflected XSS!
});

// ── SHOULD DETECT: SSRF ────────────────────────────────────────────────
router.post('/proxy', async (req, res) => {
    const { url } = req.body;
    const response = await fetch(url);  // SSRF!
    const data = await response.json();
    res.json(data);
});

// ── SHOULD DETECT: Prototype Pollution ──────────────────────────────────
router.post('/settings', (req, res) => {
    const { key, value } = req.body;
    const config = {};
    config[key] = value;  // Prototype pollution!
    res.json({ success: true });
});

// ── SHOULD DETECT: NoSQL injection (raw object as query) ────────────────
router.post('/find-user', async (req, res) => {
    const db = req.app.locals.db;
    const query = req.body;
    const user = await db.collection('users').findOne(query);  // NoSQL injection!
    res.json(user);
});

module.exports = router;
