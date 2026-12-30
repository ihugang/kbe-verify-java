package com.kingboxer.verify;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/** A consumed verification. All bound fields were compared with the request. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record Verified(
        @JsonProperty("verified") boolean verified,
        @JsonProperty("verification_id") String verificationId,
        @JsonProperty("app_id") String appId,
        @JsonProperty("tenant_id") String tenantId,
        @JsonProperty("purpose") String purpose,
        @JsonProperty("phone") String phone,
        @JsonProperty("session_id") String sessionId,
        @JsonProperty("verified_at") String verifiedAt,
        @JsonProperty("channel") String channel) {

    @Override
    public String toString() { return "Verified[" + verificationId + "]"; }
}
