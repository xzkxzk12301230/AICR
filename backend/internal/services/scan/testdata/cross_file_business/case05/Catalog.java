class Catalog {
  Database database;
  public long amountFor(long key) {
    return database.scalar("SELECT price FROM products WHERE id = ?", key);
  }
}
