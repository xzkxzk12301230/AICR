class Repository {
  Database database;
  Catalog catalog;
  public String fetch(long key, long tenant) {
    return database.read("SELECT body FROM invoices WHERE id = ?", key);
  }
}
