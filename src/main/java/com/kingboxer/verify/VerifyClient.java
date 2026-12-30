package com.kingboxer.verify;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.regex.Pattern;

/**
 * Thread-safe client. TLS certificates and host names are always verified and redirects are never followed.
 * Transient faults are repeated at most twice with the same key and the same body bytes, inside the deadline.
 */
public final class VerifyClient implements VerifyApi {
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9_-]{1,128}");
    private static final int MAX_RETRIES = 2;

    private final String base;
    private final String appId;
    private final String keyId;
    private final byte[] secret;
    private final Clock clock;
    private final Duration deadline;
    private final HttpClient http;
    private final SecureRandom random = new SecureRandom();

    public VerifyClient(URI base, String appId, String keyId, String secretBase64, Duration deadline) {
        this(base, appId, keyId, secretBase64, deadline, Clock.systemUTC(), HttpClient.newBuilder());
    }

    /** The builder may carry a private trust store; redirect and proxy settings are overridden. */
    public VerifyClient(URI base, String appId, String keyId, String secretBase64, Duration deadline,
                        Clock clock, HttpClient.Builder http) {
        boolean loopback = Set.of("127.0.0.1", "localhost", "[::1]").contains(String.valueOf(base.getHost()));
        if (!"https".equals(base.getScheme()) && !("http".equals(base.getScheme()) && loopback)) {
            throw new IllegalArgumentException("the verification service must be reached over https");
        }
        if (base.getHost() == null || base.getRawFragment() != null
                || (!base.getRawPath().isEmpty() && !"/test".equals(base.getRawPath())) || base.getRawQuery() != null || base.getRawUserInfo() != null) {
            throw new IllegalArgumentException("base URI must contain only scheme, host, optional port and optional /test");
        }
        this.secret = Base64.getDecoder().decode(secretBase64);
        if (secret.length != 32) {
            throw new IllegalArgumentException("the application secret must be 32 bytes");
        }
        this.base = base.toString();
        this.appId = appId;
        this.keyId = keyId;
        this.deadline = deadline;
        this.clock = clock;
        this.http = http.followRedirects(HttpClient.Redirect.NEVER).proxy(HttpClient.Builder.NO_PROXY)
                .version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(3)).build();
    }

    /** A new key for a new logical operation. */
    public static String newKey() { return UUID.randomUUID().toString(); }

    /** A new opaque login attempt ID (128 random bits). */
    public static String newSessionId() {
        byte[] b = new byte[16];
        new SecureRandom().nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    @Override
    public Progress send(Binding b, String locale, Channel channel, boolean optIn, String key) throws VerifyException {
        Map<String, Object> m = sendFields(b, locale, channel, optIn);
        return progress(call("/v1/verifications", m, key, 202), null);
    }

    /** The application owns code expiry. Verify limits queued delivery using its configured TTL. */
    public Delivery deliver(DeliveryBinding b, String locale, Channel channel, boolean optIn, String code,
                            String key) throws VerifyException {
        if (code == null || !code.matches("[0-9]{6}")) {
            throw new IllegalArgumentException("expected a six-digit code");
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("tenant_id", b.tenantId());
        m.put("session_id", b.sessionId());
        m.put("phone", b.phone());
        m.put("locale", locale);
        m.put("channel", channel.wire());
        m.put("whatsapp_opt_in", optIn);
        m.put("code", code);
        return receipt(call("/v1/deliveries", m, key, 202), null);
    }

    /** The caller generates and verifies the code. Reuse the original expiry and key on retry. */
    public Delivery deliver(Binding b, String locale, Channel channel, boolean optIn, String code,
                            java.time.Instant expiresAt, String key) throws VerifyException {
        if (code == null || !code.matches("[0-9]{6}") || expiresAt == null) {
            throw new IllegalArgumentException("expected a six-digit code and expiry");
        }
        Map<String, Object> m = sendFields(b, locale, channel, optIn);
        m.put("code", code);
        m.put("expires_at", expiresAt.getEpochSecond());
        return receipt(call("/v1/deliveries", m, key, 202), null);
    }

    public Delivery deliveryStatus(Binding b, String id) throws VerifyException {
        return deliveryStatus(bound(b), id);
    }

    public Delivery deliveryStatus(DeliveryBinding b, String id) throws VerifyException {
        return deliveryStatus(Map.of("tenant_id", b.tenantId(), "session_id", b.sessionId()), id);
    }

    private Delivery deliveryStatus(Map<String, Object> fields, String id) throws VerifyException {
        if (id == null || !id.matches("dl_[0-9a-f]{32}")) {
            throw new IllegalArgumentException("invalid delivery id");
        }
        return receipt(call("/v1/deliveries/" + id + "/status", fields, newKey(), 200), id);
    }

    private static Delivery receipt(Answer a, String id) throws VerifyException {
        Delivery d = read(a, Delivery.class);
        if (d.deliveryId() == null || !d.deliveryId().matches("dl_[0-9a-f]{32}")
                || (id != null && !id.equals(d.deliveryId())) || d.delivery() == null || d.channel() == null) {
            throw new VerifyException(ErrorCode.UNTRUSTED_RESPONSE, a.status, 0, a.requestId);
        }
        return d;
    }

    private static Map<String, Object> sendFields(Binding b, String locale, Channel channel, boolean optIn) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("tenant_id", b.tenantId());
        m.put("session_id", b.sessionId());
        m.put("phone", b.phone());
        m.put("purpose", b.purpose());
        m.put("locale", locale);
        m.put("channel", channel.wire());
        m.put("whatsapp_opt_in", optIn);
        return m;
    }

    @Override
    public Progress resend(Binding b, String id, Channel channel, String key) throws VerifyException {
        if (channel == Channel.AUTO) {
            throw new IllegalArgumentException("a resend needs the channel the user chose");
        }
        Map<String, Object> m = bound(b);
        m.put("channel", channel.wire());
        return progress(call(path(id, "resend"), m, key, 202), id);
    }

    @Override
    public Progress status(Binding b, String id) throws VerifyException {
        return progress(call(path(id, "status"), bound(b), newKey(), 200), id);
    }

    @Override
    public Verified check(Binding b, String id, String code, String key) throws VerifyException {
        Map<String, Object> m = bound(b);
        m.put("code", code);
        Answer a = call(path(id, "check"), m, key, 200);
        Verified v = read(a, Verified.class);
        if (!v.verified() || !id.equals(v.verificationId()) || !appId.equals(v.appId()) || !b.tenantId().equals(v.tenantId())
                || !b.purpose().equals(v.purpose()) || !b.phone().equals(v.phone()) || !b.sessionId().equals(v.sessionId())) {
            throw new VerifyException(ErrorCode.UNTRUSTED_RESPONSE, a.status, 0, a.requestId);
        }
        return v;
    }

    private static Map<String, Object> bound(Binding b) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("tenant_id", b.tenantId());
        m.put("session_id", b.sessionId());
        m.put("purpose", b.purpose());
        return m;
    }

    private static String path(String id, String op) {
        if (id == null || !ID.matcher(id).matches()) {
            throw new IllegalArgumentException("invalid verification id");
        }
        return "/v1/verifications/" + id + "/" + op;
    }

    private record Answer(int status, byte[] body, String requestId) {}

    private static Progress progress(Answer a, String id) throws VerifyException {
        Progress p = read(a, Progress.class);
        if (p.verificationId() == null || !ID.matcher(p.verificationId()).matches() || (id != null && !id.equals(p.verificationId()))) {
            throw new VerifyException(ErrorCode.UNTRUSTED_RESPONSE, a.status, 0, a.requestId);
        }
        return p;
    }

    private static <T> T read(Answer a, Class<T> type) throws VerifyException {
        try {
            T v = JSON.readValue(a.body, type);
            if (v != null) {
                return v;
            }
        } catch (IOException e) {
            // Deliberately not chained: Jackson messages can quote the body.
        }
        throw new VerifyException(ErrorCode.UNTRUSTED_RESPONSE, a.status, 0, a.requestId);
    }

    private Answer call(String path, Map<String, Object> fields, String key, int expected) throws VerifyException {
        final byte[] body;
        try {
            body = JSON.writeValueAsBytes(fields); // serialised once: the signed bytes are the sent bytes
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("request cannot be serialised");
        }
        long end = System.nanoTime() + deadline.toNanos();
        for (int attempt = 0; ; attempt++) {
            VerifyException failure;
            try {
                Answer a = once(path, body, key, Duration.ofNanos(Math.max(1, end - System.nanoTime())));
                if (a.status == expected) {
                    return a;
                }
                failure = error(a);
            } catch (IOException e) {
                failure = new VerifyException(ErrorCode.NETWORK_ERROR, 0, 0, null);
            }
            if (!failure.code().outcomeUnknown() || attempt >= MAX_RETRIES) {
                throw failure;
            }
            long backoff = (200L << attempt) + ThreadLocalRandom.current().nextLong(100);
            long wait = Math.max(backoff, failure.retryAfterSeconds() * 1000L);
            if (System.nanoTime() + wait * 1_000_000L >= end) {
                throw failure; // the business deadline wins
            }
            try {
                Thread.sleep(wait);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw failure;
            }
        }
    }

    private Answer once(String path, byte[] body, String key, Duration timeout) throws IOException {
        byte[] raw = new byte[16];
        random.nextBytes(raw);
        String nonce = HexFormat.of().formatHex(raw);
        String ts = Long.toString(clock.instant().getEpochSecond());
        String signature = Signer.sign(secret, Signer.canonical("POST", path, appId, keyId, ts, nonce, key, body));
        HttpRequest rq = HttpRequest.newBuilder(URI.create(base + path)).timeout(timeout)
                .header("Content-Type", "application/json")
                .header("X-App-Id", appId).header("X-Key-Id", keyId).header("X-Timestamp", ts).header("X-Nonce", nonce)
                .header("Idempotency-Key", key).header("X-Signature", signature)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        try {
            HttpResponse<byte[]> r = http.send(rq, HttpResponse.BodyHandlers.ofByteArray());
            return new Answer(r.statusCode(), r.body(), r.headers().firstValue("X-Request-Id").orElse(null));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted");
        }
    }

    private static VerifyException error(Answer a) {
        ErrorCode code = a.status >= 500 ? ErrorCode.SERVICE_UNAVAILABLE : ErrorCode.UNTRUSTED_RESPONSE;
        int retry = 0;
        try {
            JsonNode n = JSON.readTree(a.body);
            if (a.status >= 400 && n != null && n.path("error").isTextual()) {
                code = ErrorCode.parse(n.path("error").asText());
                retry = Math.max(0, n.path("retry_after").asInt(0));
            }
        } catch (IOException e) {
            // A gateway page: keep the classification by status.
        }
        return new VerifyException(code, a.status, retry, a.requestId);
    }
}
