import org.springframework.security.config.annotation.web.builders.HttpSecurity
class Security {
    fun configure(http: HttpSecurity) {
        http.authorizeHttpRequests { rules -> rules.requestMatchers("/public").permitAll().anyRequest().authenticated() }
    }
}
