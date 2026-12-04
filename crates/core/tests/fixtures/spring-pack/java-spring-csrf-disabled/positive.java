import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;

class Configuration {
    void configure(HttpSecurity http) {
        http.csrf(AbstractHttpConfigurer::disable);
    }
}
