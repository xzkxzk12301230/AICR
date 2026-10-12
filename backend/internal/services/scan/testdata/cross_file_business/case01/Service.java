class Service {
  Repository repository;
  public String forward(long key, long actor) {
    return repository.fetch(key, actor);
  }
}
