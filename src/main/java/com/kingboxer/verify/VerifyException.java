package com.kingboxer.verify;

/** Carries only safe diagnostics: no phone number, code, body or signature. */
public final class VerifyException extends Exception {
    private static final long serialVersionUID = 1L;
    private final ErrorCode code;
    private final int httpStatus;
    private final int retryAfterSeconds;
    private final String requestId;

    public VerifyException(ErrorCode code, int httpStatus, int retryAfterSeconds, String requestId) {
        super(code + " status=" + httpStatus + " request_id=" + requestId);
        this.code = code;
        this.httpStatus = httpStatus;
        this.retryAfterSeconds = retryAfterSeconds;
        this.requestId = requestId;
    }

    public ErrorCode code() { return code; }
    public int httpStatus() { return httpStatus; }
    /** Seconds to wait, or 0 when the service gave none. */
    public int retryAfterSeconds() { return retryAfterSeconds; }
    public String requestId() { return requestId; }
}
