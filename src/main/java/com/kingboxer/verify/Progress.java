package com.kingboxer.verify;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/** Delivery progress for the UI. It is never proof of a successful login. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record Progress(
        @JsonProperty("verification_id") String verificationId,
        @JsonProperty("status") String status,
        @JsonProperty("delivery") String delivery,
        @JsonProperty("channel") String channel,
        @JsonProperty("expires_in") int expiresIn,
        @JsonProperty("resend_after") int resendAfter,
        @JsonProperty("fallback_after") Integer fallbackAfter,
        @JsonProperty("request_id") String requestId) {}
