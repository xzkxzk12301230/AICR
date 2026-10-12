function search(db, input, callback, el) {
  // ruleid: aicr-js-sql-template-query
  db.query(`SELECT * FROM records WHERE name = '${input}'`);
  // ruleid: aicr-js-sql-template-query
  db.query(`SELECT * FROM records WHERE id = ${input}`, callback);
  // ruleid: aicr-js-sql-template-query
  db.query("SELECT * FROM records WHERE id = " + input, callback);
  // ok: aicr-js-sql-template-query
  db.query("SELECT * FROM records WHERE id = ?", [input], callback);
  // ok: aicr-js-sql-template-query
  db.query("SELECT * FROM records");
  // ruleid: aicr-js-innerhtml-assignment
  el.innerHTML = input;
  // ok: aicr-js-innerhtml-assignment
  el.textContent = input;
}
