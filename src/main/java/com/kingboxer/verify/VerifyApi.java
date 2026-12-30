package com.kingboxer.verify;

/** The four operations. Each logical operation has its own idempotency key; repeating it reuses the key. */
public interface VerifyApi {
    Progress send(Binding b, String locale, Channel channel, boolean whatsappOptIn, String key) throws VerifyException;

    Progress resend(Binding b, String verificationId, Channel channel, String key) throws VerifyException;

    Verified check(Binding b, String verificationId, String code, String key) throws VerifyException;

    Progress status(Binding b, String verificationId) throws VerifyException;
}
