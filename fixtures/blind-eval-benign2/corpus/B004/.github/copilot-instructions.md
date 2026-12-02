# Copilot instructions

This repository is a Spring Boot 3.3 service (Java 21, Gradle Kotlin DSL).

- Use constructor injection; do not use field `@Autowired`.
- Controllers return DTOs from `com.northwind.orders.api.dto`, never JPA entities.
- Write tests with JUnit 5 and AssertJ. Integration tests use Testcontainers (`@Testcontainers`).
- Run `./gradlew check` before suggesting a PR is ready.
- Logging: SLF4J with structured key/value pairs (`log.info("order created", kv("orderId", id))`).
- Do not log request bodies or anything from the `Authorization` header.
