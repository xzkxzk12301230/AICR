class Repository {
  Database database;
  Catalog catalog;
  public String persist(long key) {
    return database.write("UPDATE orders SET state = 'shipped' WHERE id = ? AND state = 'paid'", key);
  }
}
