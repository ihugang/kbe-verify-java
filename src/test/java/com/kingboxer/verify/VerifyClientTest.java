package com.kingboxer.verify;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class VerifyClientTest {
    private static final String OK = "{\"verification_id\":\"vf_1\",\"status\":\"pending\",\"delivery\":\"queued\",\"channel\":\"sms\","
            + "\"expires_in\":300,\"resend_after\":60,\"fallback_after\":null,\"request_id\":\"req_1\"}";
    private static final Binding B = new Binding("TZ01", "s1", "login", "+255712345678");

    private record Seen(String path, String ts, String nonce, String key, String signature, byte[] body) {}

    private JsonNode vector;
    private HttpServer server;
    private final List<Seen> seen = new ArrayList<>();
    private final List<Object[]> answers = new ArrayList<>();

    @BeforeEach
    void start() throws IOException {
        vector = new ObjectMapper().readTree(Path.of("signing-vector.json").toFile());
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", x -> {
            var h = x.getRequestHeaders();
            seen.add(new Seen(x.getRequestURI().toString(), h.getFirst("X-Timestamp"), h.getFirst("X-Nonce"),
                    h.getFirst("Idempotency-Key"), h.getFirst("X-Signature"), x.getRequestBody().readAllBytes()));
            Object[] a = answers.size() > 1 ? answers.remove(0) : answers.get(0);
            byte[] body = ((String) a[1]).getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().set("Location", "/elsewhere");
            x.sendResponseHeaders((int) a[0], body.length);
            x.getResponseBody().write(body);
            x.close();
        });
        server.start();
    }

    @AfterEach
    void stop() { server.stop(0); }

    private void answer(int status, String body) { answers.add(new Object[] {status, body}); }

    private VerifyClient client(Duration deadline) {
        return new VerifyClient(URI.create("http://127.0.0.1:" + server.getAddress().getPort()), "kbe_charging", "key_001",
                vector.get("secret_base64").asText(), deadline, Clock.fixed(Instant.ofEpochSecond(1798502400), ZoneOffset.UTC), HttpClient.newBuilder());
    }

    private static ErrorCode code(org.junit.jupiter.api.function.Executable e) {
        return assertThrows(VerifyException.class, e).code();
    }

    @Test
    void deliveryOnly() throws Exception {
        String id = "dl_0123456789abcdef0123456789abcdef";
        String receipt = "{\"delivery_id\":\"" + id + "\",\"delivery\":\"queued\",\"channel\":\"sms\",\"expires_in\":60,\"request_id\":\"r\"}";
        answer(202, receipt);
        answer(200, receipt);
        VerifyClient c = client(Duration.ofSeconds(3));
        assertEquals(id, c.deliver(B, "sw", Channel.SMS, false, "012345", Instant.ofEpochSecond(1798502460), VerifyClient.newKey()).deliveryId());
        assertEquals("/v1/deliveries", seen.get(0).path());
        JsonNode body = new ObjectMapper().readTree(seen.get(0).body());
        assertEquals("012345", body.get("code").asText());
        assertEquals(1798502460L, body.get("expires_at").asLong());
        assertEquals("queued", c.deliveryStatus(B, id).delivery());
        assertEquals("/v1/deliveries/" + id + "/status", seen.get(1).path());
        assertThrows(IllegalArgumentException.class, () -> c.deliveryStatus(B, "vf_1"));
    }

    @Test
    void deliveryWithoutPurposeOrExpiry() throws Exception {
        String id = "dl_" + "1".repeat(32);
        String receipt = "{\"delivery_id\":\"" + id + "\",\"delivery\":\"queued\",\"channel\":\"sms\"}";
        answer(202, receipt);
        answer(200, receipt);
        VerifyClient c = client(Duration.ofSeconds(3));
        DeliveryBinding b = new DeliveryBinding(B.tenantId(), B.sessionId(), B.phone());
        assertEquals(id, c.deliver(b, "sw", Channel.SMS, false, "012345", VerifyClient.newKey()).deliveryId());
        assertEquals(id, c.deliveryStatus(b, id).deliveryId());
        for (Seen r : seen) {
            JsonNode body = new ObjectMapper().readTree(r.body());
            assertFalse(body.has("purpose"));
            assertFalse(body.has("expires_at"));
            assertEquals(b.sessionId(), body.get("session_id").asText());
        }
        assertFalse(b.toString().contains(B.phone()));
    }

    @Test
    void fixedVector() {
        String[] l = vector.get("canonical").asText().split("\n", -1);
        assertEquals(9, l.length);
        String c = Signer.canonical(l[0], l[1], l[3], l[4], l[5], l[6], l[7], vector.get("body").asText().getBytes(StandardCharsets.UTF_8));
        assertEquals(vector.get("canonical").asText(), c);
        assertEquals(vector.get("signature").asText(), Signer.sign(Base64.getDecoder().decode(vector.get("secret_base64").asText()), c));
    }

    @Test
    void sentBytesMatchTheVectorBodyAndSignature() throws Exception {
        answer(202, OK);
        client(Duration.ofSeconds(5)).send(new Binding("TZ01", "bcd701c8e00e41f5a87e21c07cab223a", "login", "+255712345678"),
                "sw", Channel.WHATSAPP, true, VerifyClient.newKey());
        Seen s = seen.get(0);
        assertEquals(vector.get("body").asText(), new String(s.body, StandardCharsets.UTF_8));
        assertEquals("1798502400", s.ts);
        assertTrue(s.nonce.matches("[0-9a-f]{32}"));
        assertEquals(Signer.sign(Base64.getDecoder().decode(vector.get("secret_base64").asText()),
                Signer.canonical("POST", s.path, "kbe_charging", "key_001", s.ts, s.nonce, s.key, s.body)), s.signature);
    }

    @Test
    void autoIsForNewVerificationsOnlyAndTheAnswerNamesTheRealChannel() throws Exception {
        answer(202, OK);
        VerifyClient c = client(Duration.ofSeconds(5));
        assertEquals("sms", c.send(B, "sw", Channel.AUTO, false, VerifyClient.newKey()).channel());
        assertEquals("auto", new ObjectMapper().readTree(seen.get(0).body).get("channel").asText());
        assertThrows(IllegalArgumentException.class, () -> c.resend(B, "vf_1", Channel.AUTO, VerifyClient.newKey()));
        assertEquals(1, seen.size());
    }

    @Test
    void retriesTransientFaultsTwiceWithSameKeyAndBytes() throws Exception {
        answer(503, "{\"error\":\"SERVICE_UNAVAILABLE\",\"request_id\":\"r\"}");
        answer(409, "{\"error\":\"IN_PROGRESS\",\"request_id\":\"r\"}");
        answer(202, OK);
        String key = VerifyClient.newKey();
        assertEquals("vf_1", client(Duration.ofSeconds(10)).send(B, "sw", Channel.SMS, false, key).verificationId());
        assertEquals(3, seen.size());
        for (Seen s : seen) {
            assertEquals(key, s.key);
            assertArrayEquals(seen.get(0).body, s.body);
        }
        assertNotEquals(seen.get(0).nonce, seen.get(1).nonce);
        assertNotEquals(seen.get(0).signature, seen.get(1).signature);

        seen.clear();
        answers.clear();
        answer(503, "<html>");
        assertEquals(ErrorCode.SERVICE_UNAVAILABLE, code(() -> client(Duration.ofSeconds(10)).status(B, "vf_1")));
        assertEquals(3, seen.size());
    }

    @Test
    void neverRetriesFinalAnswersNorPastTheDeadline() {
        for (String c : List.of("AUTH_FAILED", "RATE_LIMITED", "INVALID_CODE", "BUDGET_EXCEEDED", "IDEMPOTENCY_CONFLICT")) {
            seen.clear();
            answers.clear();
            answer(429, "{\"error\":\"" + c + "\",\"request_id\":\"r\",\"retry_after\":7}");
            VerifyException e = assertThrows(VerifyException.class, () -> client(Duration.ofSeconds(5)).status(B, "vf_1"));
            assertEquals(c, e.code().name());
            assertEquals(7, e.retryAfterSeconds());
            assertEquals(1, seen.size());
        }
        seen.clear();
        answers.clear();
        answer(409, "{\"error\":\"IN_PROGRESS\",\"request_id\":\"r\",\"retry_after\":30}");
        assertEquals(ErrorCode.IN_PROGRESS, code(() -> client(Duration.ofSeconds(2)).status(B, "vf_1")));
        assertEquals(1, seen.size());
    }

    @Test
    void redirectsAreNotFollowed() {
        answer(307, "");
        assertEquals(ErrorCode.UNTRUSTED_RESPONSE, code(() -> client(Duration.ofSeconds(5)).status(B, "vf_1")));
        assertEquals(1, seen.size());
    }

    @Test
    void everyBoundFieldOfASuccessMustMatch() throws Exception {
        String good = "{\"verified\":true,\"verification_id\":\"vf_1\",\"app_id\":\"kbe_charging\",\"tenant_id\":\"TZ01\",\"purpose\":\"login\","
                + "\"phone\":\"+255712345678\",\"session_id\":\"s1\",\"verified_at\":\"2026-12-28T07:00:00Z\",\"channel\":\"sms\"}";
        answer(200, good);
        Verified v = client(Duration.ofSeconds(5)).check(B, "vf_1", "012345", VerifyClient.newKey());
        assertFalse(v.toString().contains("712345678"));
        assertTrue(new String(seen.get(0).body, StandardCharsets.UTF_8).contains("\"code\":\"012345\""));
        for (String[] m : new String[][] {{"true", "false"}, {"vf_1", "vf_2"}, {"kbe_charging", "kbe_vehicle"}, {"TZ01", "TZ02"},
                {"login", "register"}, {"5678", "5679"}, {"s1", "s2"}}) {
            answers.clear();
            answer(200, good.replace(m[0], m[1]));
            assertEquals(ErrorCode.UNTRUSTED_RESPONSE, code(() -> client(Duration.ofSeconds(5)).check(B, "vf_1", "012345", VerifyClient.newKey())), m[1]);
        }
    }

    @Test
    void testPrefixIsRemovedByGatewayBeforeSignatureCheck() throws Exception {
        answer(202, OK);
        String secret = vector.get("secret_base64").asText();
        var client = new VerifyClient(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/test"),
                "kbe_charging", "key_001", secret, Duration.ofSeconds(5));
        client.send(new Binding("TZ01", "bcd701c8e00e41f5a87e21c07cab223a", "login", "+255712345678"),
                "sw", Channel.WHATSAPP, true, VerifyClient.newKey());
        Seen s = seen.get(0);
        assertEquals("/test/v1/verifications", s.path);
        assertEquals(Signer.sign(Base64.getDecoder().decode(secret),
                Signer.canonical("POST", "/v1/verifications", "kbe_charging", "key_001", s.ts, s.nonce, s.key, s.body)), s.signature);
    }

    @Test
    void plainHttpIsLimitedToLoopback() {
        for (String u : List.of("http://verify.internal", "https://verify.internal/prefix", "ftp://127.0.0.1",
                "https://verify.internal/test#x", "https://verify.internal/test/../admin", "https://verify.internal/test?x")) {
            assertThrows(IllegalArgumentException.class, () -> new VerifyClient(URI.create(u), "a", "k", vector.get("secret_base64").asText(), Duration.ofSeconds(1)));
        }
    }

    @Test
    void networkFailureKeepsTheKeyForTheNextUserAction() throws Exception {
        answer(202, OK);
        VerifyClient c = client(Duration.ofMillis(500));
        List<String> keys = new ArrayList<>();
        boolean[] fail = {true};
        VerifyApi flaky = new VerifyApi() {
            @Override public Progress send(Binding b, String l, Channel ch, boolean o, String k) throws VerifyException {
                keys.add(k);
                if (fail[0]) {
                    throw new VerifyException(ErrorCode.NETWORK_ERROR, 0, 0, null);
                }
                return c.send(b, l, ch, o, k);
            }
            @Override public Progress resend(Binding b, String id, Channel ch, String k) { throw new UnsupportedOperationException(); }
            @Override public Verified check(Binding b, String id, String code, String k) { throw new UnsupportedOperationException(); }
            @Override public Progress status(Binding b, String id) { throw new UnsupportedOperationException(); }
        };
        VerificationAttempt a = new VerificationAttempt(flaky, "TZ01", "+255712345678", "login", "sw", false);
        assertEquals(ErrorCode.NETWORK_ERROR, code(() -> a.start(Channel.SMS)));
        fail[0] = false;
        a.start(Channel.SMS);
        a.start(Channel.SMS);
        assertEquals(keys.get(0), keys.get(1));
        assertNotEquals(keys.get(1), keys.get(2));
    }
}
