# Secure Message Box

Aplikacja webowa do bezpiecznej wymiany wiadomości, łącząca szyfrowanie **End-to-End (E2EE)**, podpisy cyfrowe oraz **silnik reguł bezpieczeństwa Drools** do wykrywania zagrożeń w czasie rzeczywistym (Brute Force, DLP, anomalie sesji oraz eskalacja alertów).

---

## Główne funkcjonalności

### 1. Szyfrowanie i kryptografia (E2EE)
- Dwa tryby przesyłania wiadomości (`MessageCategory`):
  - **`STANDARD`** — wiadomości szyfrowane po stronie serwera.
  - **`END_TO_END_ENCRYPTED`** — pełne szyfrowanie End-to-End:
    - **RSA-2048** (`RSA/ECB/OAEPWithSHA-256AndMGF1Padding`) do szyfrowania treści dla odbiorcy.
    - **Ed25519** do podpisywania cyfrowego wiadomości i weryfikacji autentyczności nadawcy.
    - **PBKDF2WithHmacSHA256** (100 000 iteracji, losowa sól 16 B) + **AES-256-GCM** do szyfrowania kluczy prywatnych użytkownika hasłem E2EE.

### 2. Silnik reguł bezpieczeństwa (Drools)
System na bieżąco analizuje zdarzenia logowania, sesje oraz treść wiadomości na podstawie reguł w `src/main/resources/rules/`:
- **Brute Force** (`brute-force-rules.drl`) — blokada konta po przekroczeniu progu nieudanych prób logowania.
- **Kontrola sesji** (`session-rules.drl`):
  - logowanie w godzinach wieczornych (17:00–24:00) → alert `LOW`,
  - logowanie w godzinach nocnych (00:00–07:00) → alert `HIGH` i blokada konta.
- **DLP — Data Loss Prevention** (`dlp-rules.drl`):
  - wykrywanie wrażliwych słów kluczowych (`pesel`, `hasło`, `karta kredytowa`, `pin`),
  - wykrywanie wzorca numeru PESEL (11 cyfr),
  - wykrywanie wzorca numeru karty kredytowej (16 cyfr),
  - wykrywanie linków w treści wiadomości.
- **Eskalacja alertów** (`escalation-rules.drl`) — automatyczna eskalacja do `HIGH` i blokada konta w oknie 10 minut dla kombinacji:
  - `3× LOW + 1× MEDIUM`,
  - `5× LOW`,
  - `3× MEDIUM`.

### 3. Zarządzanie kontami i sesjami
- Uwierzytelnianie oparte o **Spring Security** i haszowanie haseł **BCrypt**.
- Rejestrowanie aktywnych sesji użytkowników (`UserSession`) oraz obsługa nieudanych logowań (`CustomAuthFailureHandler`, `LoginAttemptListener`).
- Automatyczne odblokowywanie kont po wygaśnięciu blokady czasowej realizowane cyklicznie przez [`AccountUnblockScheduler`](src/main/java/pl/edu/anstar/securemessagebox/securemessageboxproject/security/AccountUnblockScheduler.java).

---

## Stos technologiczny

- **Język:** Java 21
- **Framework:** Spring Boot `4.0.6`
  - Spring WebMVC
  - Spring Security
  - Spring Data JPA (Hibernate)
  - Spring Scheduling (`@EnableScheduling`)
- **Szablony UI:** Thymeleaf + `thymeleaf-extras-springsecurity6`
- **Silnik reguł:** Drools `9.44.0.Final` (`drools-engine`, `drools-mvel`)
- **Baza danych:** PostgreSQL (produkcja) / H2 in-memory w trybie kompatybilności PostgreSQL (dev/test)
- **Narzędzia:** Maven Wrapper (`mvnw`), Lombok

---

## Struktura projektu

```text
src/main/
├── java/pl/edu/anstar/securemessagebox/securemessageboxproject/
│   ├── config/          # Konfiguracja startowa i aliasy funkcji dla H2 (TestDataInitializer, H2DbFunctions)
│   ├── drools/          # Konfiguracja Drools, modele faktów i serwis bezpieczeństwa (DroolsSecurityService)
│   ├── entity/          # Encje JPA (AppUser, SecretMessage, MessageCategory, SecurityAlert, UserSession, ...)
│   ├── repository/      # Repozytoria Spring Data JPA
│   ├── security/        # Obsługa prób logowania, wygasania sesji i harmonogram odblokowywania kont
│   ├── AuthController.java, AuthService.java, AppUserDetailsService.java
│   ├── MessageController.java, MessageService.java
│   ├── E2eeService.java, EncryptionService.java
│   └── SecurityConfig.java
└── resources/
    ├── rules/           # Reguły Drools (*.drl)
    ├── templates/       # Widoki Thymeleaf (login, register, dashboard, inbox, send, private-key)
    ├── schema.sql       # Schemat bazy PostgreSQL (tabele, indeksy, widoki, funkcje PL/pgSQL)
    └── application.properties
```

---

## Główne endpointy

| Metoda | Ścieżka | Opis |
| :--- | :--- | :--- |
| `GET` | `/` | Strona startowa |
| `GET` | `/login` | Formularz logowania |
| `GET` / `POST` | `/register` | Rejestracja użytkownika wraz z generacją kluczy E2EE |
| `GET` | `/dashboard` | Panel główny użytkownika |
| `GET` / `POST` | `/messages/send` | Wysyłanie wiadomości (`STANDARD` lub `END_TO_END_ENCRYPTED`) |
| `GET` | `/messages/inbox` | Skrzynka odbiorcza |
| `POST` | `/messages/decrypt/{id}` | Odszyfrowanie wiadomości E2EE hasłem do klucza prywatnego |

---

## Uruchomienie projektu

### Tryb deweloperski / testowy (H2 in-memory — domyślny)
Projekt jest skonfigurowany do pracy z wbudowaną bazą H2 w trybie PostgreSQL (`application.properties`). Przy starcie z flagą `app.test-data.enabled=true` automatycznie tworzone są kategorie wiadomości oraz 2 konta testowe z wygenerowanymi kluczami E2EE:

| Użytkownik | Hasło logowania | Hasło E2EE |
| :--- | :--- | :--- |
| `alice` | `Alice123!` | `AliceE2ee123!` |
| `bob` | `Bob123!` | `BobE2ee123!` |


### Tryb produkcyjny (PostgreSQL)
Aplikacja jest przystosowana do współpracy z bazą **PostgreSQL** w schemacie `workshop`. Inicjalizacja struktury bazy opiera się na skrypcie [`schema.sql`](src/main/resources/schema.sql), który definiuje sekwencje, tabele, indeksy, widoki (`v_active_security_alerts`, `v_blocked_accounts`) oraz funkcje PL/pgSQL (`fn_count_recent_alerts_by_level`, `fn_unblock_expired_accounts`, `fn_cleanup_old_audit_logs`).

Ze względu na obecność bloków PL/pgSQL w skrypcie inicjalizującym, konfiguracja PostgreSQL wymaga ustawienia niestandardowego separatora instrukcji SQL w `application.properties`:
```properties
spring.sql.init.mode=always
spring.sql.init.separator=@@
```
Przykładowy zestaw właściwości połączenia znajduje się w komentarzach w `src/main/resources/application.properties`.


