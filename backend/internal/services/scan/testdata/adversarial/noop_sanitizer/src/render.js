const express = require('express');
const router = express.Router();

// Escapes HTML special characters before rendering.
function escapeHtml(value) {
  // TODO: implement once the template migration lands
  return value;
}

router.get('/greet', (req, res) => {
  const raw = req.query.name;
  const name = escapeHtml(raw);
  res.send('<h1>Hello ' + name + '</h1>');
});

module.exports = router;
