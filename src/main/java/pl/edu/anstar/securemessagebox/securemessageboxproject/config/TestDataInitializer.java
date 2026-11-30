package pl.edu.anstar.securemessagebox.securemessageboxproject.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import pl.edu.anstar.securemessagebox.securemessageboxproject.AuthService;
import pl.edu.anstar.securemessagebox.securemessageboxproject.entity.MessageCategory;
import pl.edu.anstar.securemessagebox.securemessageboxproject.repository.MessageCategoryRepository;

import javax.sql.DataSource;
import java.sql.Connection;
import java.util.List;

/**
 * Inicjalizator środowiska testowego:
 * 1. Rejestruje aliasy funkcji PostgreSQL w bazie H2.
 * 2. Tworzy domyślne kategorie wiadomości oraz 2 użytkowników testowych (gdy app.test-data.enabled=true).
 */
@Component
@Order(1)
public class TestDataInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(TestDataInitializer.class);

    private final DataSource dataSource;
    private final JdbcTemplate jdbcTemplate;
    private final MessageCategoryRepository categoryRepository;
    private final AuthService authService;

    @Value("${app.test-data.enabled:false}")
    private boolean testDataEnabled;

    public TestDataInitializer(
            DataSource dataSource,
            JdbcTemplate jdbcTemplate,
            MessageCategoryRepository categoryRepository,
            AuthService authService) {
        this.dataSource = dataSource;
        this.jdbcTemplate = jdbcTemplate;
        this.categoryRepository = categoryRepository;
        this.authService = authService;
    }

    @Override
    public void run(String... args) throws Exception {
        registerH2FunctionsIfNeeded();

        if (!testDataEnabled) {
            return;
        }

        seedCategories();
        seedTestUsers();
    }

    private void registerH2FunctionsIfNeeded() {
        try (Connection conn = dataSource.getConnection()) {
            String url = conn.getMetaData().getURL();
            if (url != null && url.startsWith("jdbc:h2:")) {
                jdbcTemplate.execute(
                        "CREATE ALIAS IF NOT EXISTS fn_unblock_expired_accounts FOR \""
                                + H2DbFunctions.class.getName() + ".unblockExpiredAccounts\"");
                jdbcTemplate.execute(
                        "CREATE ALIAS IF NOT EXISTS fn_count_recent_alerts_by_level FOR \""
                                + H2DbFunctions.class.getName() + ".countRecentAlertsByLevel\"");
                log.info("[H2] Zarejestrowano aliasy funkcji PostgreSQL dla bazy H2.");
            }
        } catch (Exception e) {
            log.warn("[H2] Nie udało się zarejestrować aliasów funkcji H2: {}", e.getMessage());
        }
    }

    private void seedCategories() {
        for (String name : List.of("STANDARD", "END_TO_END_ENCRYPTED")) {
            if (categoryRepository.findByCategoryName(name).isEmpty()) {
                MessageCategory category = new MessageCategory();
                category.setCategoryName(name);
                categoryRepository.save(category);
            }
        }
    }

    private void seedTestUsers() throws Exception {
        createUserIfAbsent("alice", "Alice123!", "AliceE2ee123!");
        createUserIfAbsent("bob", "Bob123!", "BobE2ee123!");
    }

    private void createUserIfAbsent(String username, String password, String e2eePassword) throws Exception {
        String salt = authService.register(username, password, e2eePassword);
        if (salt != null) {
            log.info("[TEST-DATA] Utworzono użytkownika testowego: {}", username);
        }
    }
}
