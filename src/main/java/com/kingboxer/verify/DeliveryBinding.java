package com.kingboxer.verify;

import java.util.Objects;

/** Backend-owned binding for delivery of an application-generated code. */
public record DeliveryBinding(String tenantId, String sessionId, String phone) {
    public DeliveryBinding {
        Objects.requireNonNull(tenantId);
        Objects.requireNonNull(sessionId);
        Objects.requireNonNull(phone);
    }

    @Override
    public String toString() { return "DeliveryBinding[" + tenantId + "]"; }
}
