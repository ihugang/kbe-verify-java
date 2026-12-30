package com.kingboxer.verify;

import java.util.HashMap;
import java.util.Map;

/**
 * Server-side state of one login attempt: session ID, latest verification and the keys of operations whose outcome is
 * still unknown. Keep it in the backend's session store; the app only ever sends the number, channel choice and code.
 * A changed number needs a new attempt, which abandons this one.
 */
public final class VerificationAttempt {
    private interface Call<T> { T run(String key) throws VerifyException; }

    private final VerifyApi api;
    private final Binding binding;
    private final String locale;
    private final boolean whatsappOptIn;
    private final Map<String, String> open = new HashMap<>();
    private String verificationId;
    private Verified verified;

    public VerificationAttempt(VerifyApi api, String tenantId, String phone, String purpose, String locale, boolean whatsappOptIn) {
        this.api = api;
        this.binding = new Binding(tenantId, VerifyClient.newSessionId(), purpose, phone);
        this.locale = locale;
        this.whatsappOptIn = whatsappOptIn;
    }

    public Binding binding() { return binding; }

    public synchronized Progress start(Channel channel) throws VerifyException {
        Progress p = keyed("start:" + channel, k -> api.send(binding, locale, channel, whatsappOptIn, k));
        verificationId = p.verificationId();
        return p;
    }

    public synchronized Progress resend(Channel channel) throws VerifyException {
        return keyed("resend:" + channel, k -> api.resend(binding, id(), channel, k));
    }

    public synchronized Progress status() throws VerifyException { return api.status(binding, id()); }

    /** Returns the same result when the app repeats a request whose answer it lost. */
    public synchronized Verified check(String code) throws VerifyException {
        if (verified == null) {
            verified = keyed("check:" + code, k -> api.check(binding, id(), code, k));
        }
        return verified;
    }

    private String id() {
        if (verificationId == null) {
            throw new IllegalStateException("no code was requested in this session");
        }
        return verificationId;
    }

    /** Keeps the key while the outcome is unknown and forgets it after a definitive answer. */
    private <T> T keyed(String op, Call<T> call) throws VerifyException {
        String key = open.computeIfAbsent(op, x -> VerifyClient.newKey());
        try {
            T r = call.run(key);
            open.remove(op);
            return r;
        } catch (VerifyException e) {
            if (!e.code().outcomeUnknown()) {
                open.remove(op);
            }
            throw e;
        }
    }
}
