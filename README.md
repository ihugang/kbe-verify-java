# KingBoxer Verify Java SDK

Server-side client for Java 21+. Use the verification mode configured for the application and purpose in your integration guide.

## Maven

```xml
<dependency>
  <groupId>com.kingboxer.verify</groupId>
  <artifactId>kbe-verify-sdk</artifactId>
  <version>0.4.1</version>
</dependency>
```

Run `mvn clean verify` to build the SDK and run the local tests. To use the source checkout before publication, run `mvn install`. The signing vector is a synthetic fixture for the tests.

## Client

```java
import com.kingboxer.verify.*;
import java.net.URI;
import java.time.Duration;

class Example {
    final VerifyClient client = new VerifyClient(
        URI.create(System.getenv("KBE_BASE_URL")),
        System.getenv("KBE_APP_ID"), System.getenv("KBE_KEY_ID"),
        System.getenv("KBE_SECRET_BASE64"), Duration.ofSeconds(10));

    Binding login(String tenant, String e164) {
        return new Binding(tenant, VerifyClient.newSessionId(), "login", e164);
    }
}
```

Use the HTTPS base URL from your guide, without a trailing slash. Keep the signing secret in the backend secret store. Persist the binding and a fresh `VerifyClient.newKey()` per operation. For a retry of the same operation, reuse the key and the original request fields.

* **MANAGED** — call `send`, save the verification ID and use `check` with the same binding. Verify the returned identity and binding before completing the operation once.
* **DELIVERY_ONLY** — generate a secure six-digit string, preserve leading zeros and use `new DeliveryBinding(tenant, VerifyClient.newSessionId(), e164)` and call `client.deliver(binding, "en", Channel.SMS, false, code, requestKey)` without purpose or expiry. Verify selects the authorized delivery route and applies its queue TTL. Your backend must enforce expiry, attempt limits and atomic single use. Use `deliveryStatus` only to track transport. Delivery does not establish identity.

Never log codes or secrets. Only enable WhatsApp with user consent.

## License

Apache-2.0. See [LICENSE](LICENSE).
