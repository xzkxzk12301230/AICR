class Entry {
  Service service;
  @GetMapping("/invoice")
  public String entry(@RequestParam long key) {
    return service.forward(key, Sessions.tenant());
  }
}
