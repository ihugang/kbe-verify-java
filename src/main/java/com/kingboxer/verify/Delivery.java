package com.kingboxer.verify;

import com.fasterxml.jackson.annotation.JsonProperty;

/** A delivery receipt is never proof that the user has verified a phone. */
public record Delivery(
        @JsonProperty("delivery_id") String deliveryId,
        String delivery,
        String channel,
        @JsonProperty("expires_in") int expiresIn,
        @JsonProperty("request_id") String requestId) {}
