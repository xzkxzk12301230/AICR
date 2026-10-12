class Repository {
  Database database;
  Catalog catalog;
  public String persist(long key, long amount) {
    return database.write("UPDATE balances SET credit = credit + ? WHERE id = ?", amount, key);
  }
}
