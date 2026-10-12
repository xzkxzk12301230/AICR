package benchmark

func (h *OrderHandler) UpdateOrder(c *Context) {
	id := c.Param("id")
	order := h.repo.GetById(id)
	order.Status = c.Body("status")
	order.Amount = c.Body("amount")
	h.repo.Save(order)
}

func (h *OrderHandler) UpdateEntity(c *Context) {
	var order Order
	c.ShouldBindJSON(&order)
	order.Status = c.Body("status")
	h.repo.Save(order)
}

func (h *OrderHandler) ApproveRefund(c *Context) {
	id := c.Param("id")
	refund := h.repo.GetById(id)
	refund.SetStatus("approved")
	h.repo.Save(refund)
}

func (h *OrderHandler) RedeemCoupon(c *Context) {
	couponID := c.Param("couponId")
	coupon := h.repo.GetById(couponID)
	coupon.Status = "used"
	h.repo.Save(coupon)
}

func (h *OrderHandler) ChangeRole(c *Context) {
	userID := c.Param("userId")
	user := h.repo.GetById(userID)
	user.Role = c.Body("role")
	h.repo.Save(user)
}

func (h *OrderHandler) PurchaseStock(c *Context) {
	sku := c.Param("sku")
	stock := h.repo.GetStock(sku)
	if stock.Available > 0 {
		stock.Available--
		h.repo.UpdateStock(stock)
	}
}

