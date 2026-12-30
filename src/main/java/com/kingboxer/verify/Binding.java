package com.kingboxer.verify;

import java.util.Objects;

/** The server-side facts a verification is tied to. Never build it from client-supplied tenant or IDs. */
public record Binding(String tenantId, String sessionId, String purpose, String phone) {
    public Binding {
        Objects.requireNonNull(tenantId);
        Objects.requireNonNull(sessionId);
        Objects.requireNonNull(purpose);
        Objects.requireNonNull(phone);
    }

    @Override
    public String toString() { return "Binding[" + tenantId + "," + purpose + "]"; }
}
