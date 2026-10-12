class Service {
  Repository repository;
  public String forward(long key, long tenant) {
    return repository.fetch(key, tenant);
  }
}
