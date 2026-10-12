class Repository {
  Database database;
  Catalog catalog;
  public String fetch(long key, long actor) {
    return database.read("SELECT body FROM documents WHERE id = ? AND owner_id = ?", key, actor);
  }
}
