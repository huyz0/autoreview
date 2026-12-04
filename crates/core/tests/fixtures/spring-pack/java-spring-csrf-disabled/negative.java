import org.springframework.security.config.annotation.web.builders.HttpSecurity;

class Configuration {
    void configure(HttpSecurity http) {
        http.csrf(csrf -> csrf.csrfTokenRepository(repository));
        http.csrf(CustomSetup::disable);
    }
}
