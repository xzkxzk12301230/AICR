class Entry {
  Service service;
  @PostMapping("/purchase")
  public String entry(@RequestParam long key, @RequestParam long amount) {
    return service.forward(key, amount);
  }
}
