// Test fixture: Safe patterns that taint-trail should NOT flag
const express = require('express');
const router = express.Router();
const Joi = require('joi');
const { ObjectId } = require('mongodb');

const searchSchema = Joi.object({
    search: Joi.string().max(100),
    category: Joi.string().valid('a', 'b', 'c'),
});

// ── SAFE: Joi-validated input ───────────────────────────────────────────
router.get('/search', (req, res) => {
    const { error, value } = searchSchema.validate(req.query, { stripUnknown: true });
    if (error) return res.status(400).json({ error: error.message });
    const results = data.filter(d => d.category === value.category);
    res.json(results);
});

// ── SAFE: parseInt coercion ─────────────────────────────────────────────
router.get('/item/:id', async (req, res) => {
    const id = parseInt(req.params.id);
    if (isNaN(id)) return res.status(400).json({ error: 'Invalid ID' });
    res.json({ id });
});

// ── SAFE: ObjectId validation ───────────────────────────────────────────
router.get('/user/:id', async (req, res) => {
    const db = req.app.locals.db;
    const user = await db.collection('users').findOne({ _id: new ObjectId(req.params.id) });
    res.json(user);
});

// ── SAFE: JSON response (not HTML) ─────────────────────────────────────
router.get('/api/data', (req, res) => {
    res.json({ query: req.query.q });
});

// ── SAFE: Regex-escaped search ──────────────────────────────────────────
router.get('/safe-search', (req, res) => {
    const escaped = req.query.search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const searchRegex = new RegExp(escaped, 'i');
    res.json({ pattern: searchRegex.source });
});

module.exports = router;
