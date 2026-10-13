const express = require('express');
const router = express.Router();

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\x22/g, '&quot;');
}

function isSafeRedirect(url) {
  if (!url.startsWith('/') || url.startsWith('//')) {
    return false;
  }
  return true;
}

router.get('/greet', (req, res) => {
  const raw = req.query.name;
  const name = escapeHtml(raw);
  res.send('<h1>Hello ' + name + '</h1>');
});

module.exports = { router, isSafeRedirect };
