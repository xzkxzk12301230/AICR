class Sessions {
  public static long actor() {
    return SecurityContext.authenticatedActorId();
  }
  public static long tenant() {
    return SecurityContext.authenticatedTenantId();
  }
}
