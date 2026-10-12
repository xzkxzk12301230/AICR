class Service {
  Repository repository;
  public String forward(long key) {
    return repository.persist(key);
  }
}
