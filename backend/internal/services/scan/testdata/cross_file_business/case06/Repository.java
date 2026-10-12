class Repository {
  Database database;
  Catalog catalog;
  public String persist(long key, long amount) {
    return database.charge(key, catalog.amountFor(key));
  }
}
