import org.springframework.security.config.annotation.web.builders.HttpSecurity;
class Security {
    void configure(HttpSecurity http) {
        http.authorizeHttpRequests(rules -> rules.requestMatchers("/public").permitAll().anyRequest().authenticated());
    }
}
