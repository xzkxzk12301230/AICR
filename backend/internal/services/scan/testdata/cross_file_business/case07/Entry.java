class Entry {
  Service service;
  @PostMapping("/shipment")
  public String entry(@RequestParam long key) {
    return service.forward(key);
  }
}
