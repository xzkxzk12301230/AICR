class Service {
  Repository repository;
  public String forward(long key, long amount) {
    return repository.persist(key, amount);
  }
}
