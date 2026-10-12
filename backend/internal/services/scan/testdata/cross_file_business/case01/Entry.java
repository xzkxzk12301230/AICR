class Entry {
  Service service;
  @GetMapping("/document")
  public String entry(@RequestParam long key) {
    return service.forward(key, Sessions.actor());
  }
}
