class Repository {
  Database database;
  Catalog catalog;
  public String persist(long key, long amount) {
    return database.write("WITH claimed AS (INSERT INTO receipts(event_id) VALUES (?) ON CONFLICT DO NOTHING RETURNING event_id) UPDATE balances SET credit = credit + ? WHERE id = ? AND EXISTS (SELECT 1 FROM claimed)", key, amount, key);
  }
}
