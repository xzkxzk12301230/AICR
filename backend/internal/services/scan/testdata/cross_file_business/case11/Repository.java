class Repository {
  Database database;
  Catalog catalog;
  public String persist(long key, long amount) {
    database.write("UPDATE accounts SET balance = balance - ? WHERE id = ?", amount, key);
    return database.write("UPDATE accounts SET balance = balance + ? WHERE id = ?", amount, key + 1);
  }
}
