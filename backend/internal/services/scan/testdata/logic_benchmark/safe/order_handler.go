package benchmark

func (h *OrderHandler) UpdateOrder(c *Context) {
	id := c.Param("id")
	currentUser := h.currentUser(c)
	order := h.repo.GetById(id)
	if order.OwnerID != currentUser.ID {
		return
	}
	var request UpdateOrderRequest
	c.ShouldBindJSON(&request)
	if order.Status != "pending" {
		return
	}
	order.Amount = h.priceService.Calculate(order.ProductID, request.Quantity)
	h.repo.Save(order)
}

func (h *OrderHandler) ApproveRefund(c *Context) {
	h.authorize(c, "refund:approve")
	id := c.Param("id")
	refund := h.repo.GetById(id)
	if refund.Status != "requested" {
		return
	}
	h.repo.Transaction(func(tx Transaction) {
		refund.SetStatus("approved")
		tx.Save(refund)
	})
}

func (h *OrderHandler) RedeemCoupon(c *Context) {
	requestID := c.Query("requestId")
	if h.idempotency.AlreadyProcessed(requestID) {
		return
	}
	couponID := c.Param("couponId")
	coupon := h.repo.GetById(couponID)
	currentUser := h.currentUser(c)
	if coupon.OwnerID != currentUser.ID {
		return
	}
	h.repo.Transaction(func(tx Transaction) {
		tx.ConsumeOnce(coupon, requestID)
	})
}

func (h *OrderHandler) PurchaseStock(c *Context) {
	sku := c.Param("sku")
	h.repo.Transaction(func(tx Transaction) {
		stock := tx.SelectForUpdate(sku)
		if stock.Available > 0 {
			stock.Available--
			tx.UpdateStock(stock)
		}
	})
}
