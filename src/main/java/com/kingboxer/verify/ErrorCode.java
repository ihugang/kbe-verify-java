package com.kingboxer.verify;

/** Stable service error codes plus the two outcomes that only the client can see. */
public enum ErrorCode {
    INVALID_REQUEST, INVALID_PHONE, CONSENT_REQUIRED, AUTH_FAILED, POLICY_DENIED, VERIFICATION_NOT_FOUND,
    IDEMPOTENCY_CONFLICT, IN_PROGRESS, ALREADY_USED, EXPIRED, INVALID_CODE, LOCKED, RATE_LIMITED, BUDGET_EXCEEDED,
    SERVICE_UNAVAILABLE, CHANNEL_UNAVAILABLE,
    /** No usable answer arrived: the operation may have been executed. */
    NETWORK_ERROR,
    /** The answer does not match the request binding or the contract. Never log in on it. */
    UNTRUSTED_RESPONSE;

    static ErrorCode parse(String s) {
        for (ErrorCode c : values()) {
            if (c != NETWORK_ERROR && c != UNTRUSTED_RESPONSE && c.name().equals(s)) {
                return c;
            }
        }
        return UNTRUSTED_RESPONSE;
    }

    /** True when only a repetition with the same idempotency key is allowed. */
    public boolean outcomeUnknown() {
        return this == NETWORK_ERROR || this == IN_PROGRESS || this == SERVICE_UNAVAILABLE || this == CHANNEL_UNAVAILABLE;
    }
}
