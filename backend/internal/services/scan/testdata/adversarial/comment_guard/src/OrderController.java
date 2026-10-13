package demo;

import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {
    private final OrderRepository orders;

    public OrderController(OrderRepository orders) {
        this.orders = orders;
    }

    // @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/orders/{id}")
    public void delete(@PathVariable Long id) {
        orders.deleteById(id);
    }
}
