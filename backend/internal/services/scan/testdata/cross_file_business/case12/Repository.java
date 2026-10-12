class Repository {
  Database database;
  Catalog catalog;
  public String persist(long key, long amount) {
    database.beginTransaction();
    try {
      database.write("UPDATE accounts SET balance = balance - ? WHERE id = ?", amount, key);
      String result = database.write("UPDATE accounts SET balance = balance + ? WHERE id = ?", amount, key + 1);
      database.commit();
      return result;
    } catch (Exception failure) {
      database.rollback();
      throw failure;
    }
  }
}
