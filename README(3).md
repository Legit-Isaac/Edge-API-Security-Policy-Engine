# Project 4: Edge API Security Policy Engine

Project 4 implements a Java-based edge security policy engine for a REST API. It simulates an API gateway placed in front of internal microservices and decides whether each request should be allowed or denied.

The project focuses on three major API security threats:

- **BOLA/API1:** Broken Object Level Authorization
- **API4:** Unrestricted Resource Consumption
- **Injection and malformed payloads**

## Request evaluation pipeline

Every request is evaluated in this order:

```text
Rate limiting
    ↓
Authentication and BOLA authorization
    ↓
Schema validation
    ↓
Allow or deny
```

The order matters. A request that has exceeded its rate limit receives `429` before authentication or schema validation is attempted.

## Main components

### `EdgePolicy.java`

`EdgePolicy` contains the security policy implementation.

#### Rate limiting

`allowRateLimit()` maintains a token bucket for each client IP address.

- New buckets start full.
- Tokens refill lazily when a request arrives.
- Each accepted request consumes one token.
- Requests without an available token are rejected.

The refill calculation is:

```text
tokens = min(capacity, tokens + elapsedSeconds × refillRate)
```

#### Authentication and BOLA protection

`checkAuthAndBola()`:

1. Verifies that a token exists and is registered.
2. Validates the requested route.
3. Extracts the requested resource owner from the path.
4. Allows the request only when the caller owns the object or has the `admin` role.

The caller identity comes from the verified token, not from a client-supplied header.

#### Schema validation

`validateSchema()` performs positive allowlist validation.

For order requests, only these fields are accepted:

```text
item
amount
```

The validator rejects unknown fields, duplicate fields, missing fields, invalid item characters, invalid numbers, and amounts outside the range `1` through `10000`.

#### Final decision

`evaluate()` runs the complete security pipeline and returns a `Main.Decision` object.

### `Main.java`

`Main` is a trace-file test harness. It reads configuration, token, and request entries, sends each request through `EdgePolicy`, and prints the result and summary statistics.

## HTTP decision codes

| Code | Meaning | Example cause |
|---:|---|---|
| `200` | OK | Request passed every policy check |
| `400` | Bad Request | Invalid or malformed schema |
| `401` | Unauthorized | Missing or unknown token |
| `403` | Forbidden | BOLA authorization failure |
| `429` | Too Many Requests | Token bucket has no available token |

Rate-limited HTTP responses should also provide a `Retry-After` header in a real gateway. The trace harness records the status and reason but does not implement a real HTTP server.

## Trace-file format

Trace files use these directives:

```text
BUCKET <capacity> <refill-rate>
TOKEN <token> <user-id> <role>
REQ <timestamp-ms> <ip> <token> <method> <path> [body]
```

Example:

```text
BUCKET 3 1
TOKEN token42 user_42 user
TOKEN admintoken admin_1 admin
REQ 1000 10.0.0.5 token42 GET /users/user_42 -
REQ 1010 10.0.0.5 token42 GET /users/CEO-private -
REQ 1020 10.0.0.5 token42 POST /orders/user_42 item=book;amount=5
```

The `-` symbol represents no request body. Bodies must not contain spaces because the trace parser separates fields using whitespace.

## Running the project

Compile the Java files:

```bash
javac Main.java EdgePolicy.java
```

Run the trace harness:

```bash
java Main path/to/trace-file
```

If a `Makefile` and test traces are provided, the project can also be tested with:

```bash
make test
```

## Example results

An allowed request may produce:

```text
ALLOW req=0 ip=10.0.0.5 user=user_42 method=GET path=/users/user_42 status=200
```

A BOLA attempt may produce:

```text
DENY req=1 ip=10.0.0.5 method=GET path=/users/CEO-private status=403 reason=BOLA_FORBIDDEN
```

An invalid request body may produce:

```text
DENY req=2 ip=10.0.0.5 method=POST path=/orders/user_42 status=400 reason=SCHEMA_INVALID
```

## Important implementation details

- Rate limiting occurs before authentication and schema validation.
- `401` represents an authentication failure.
- `403` represents an authorization failure in the normal BOLA case.
- The implementation maps `UNKNOWN_ROUTE` to `403` inside `evaluate()`.
- The source code uses ordinary `HashMap` objects and is intended for the sequential trace harness.
- A production gateway would need per-bucket synchronization for concurrent requests.
- The project does not implement real sockets, TLS, backend services, cryptographic token verification, or asynchronous audit logging.

## Learning objectives

After completing this project, you should be able to:

- Explain how an edge API gateway protects backend services.
- Implement a lazy-refill token bucket.
- Distinguish authentication from authorization.
- Detect and prevent BOLA attacks.
- Apply positive schema validation.
- Map security decisions to HTTP status codes.
- Understand why concurrent rate-limit operations must be atomic.
- Explain why real gateways should fail closed and protect sensitive audit data.
