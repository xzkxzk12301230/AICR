class Entry {
  Service service;
  @PostMapping("/settlement")
  public String entry(@RequestParam long key, @RequestParam long amount) {
    return service.forward(key, amount);
  }
}
