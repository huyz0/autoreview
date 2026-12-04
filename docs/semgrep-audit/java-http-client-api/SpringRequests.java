package fixtures.spring;

import java.net.URI;
import org.springframework.web.client.RestTemplate;

class SpringRequests {
    private final RestTemplate shared = new RestTemplate();

    void cleartext() {
        var client = new RestTemplate();
        client.getForObject("http://stock.example.invalid/items", String.class);
    }

    void secure() {
        var client = new RestTemplate();
        client.getForObject("https://stock.example.invalid/items", String.class);
    }

    void dynamic(String address) {
        var client = new RestTemplate();
        client.getForObject(address, String.class);
    }

    void local() {
        var client = new RestTemplate();
        client.getForObject("http://localhost:8180/items", String.class);
    }

    void template() {
        var client = new RestTemplate();
        client.getForObject("http://stock.example.invalid/items/{id}", String.class, 7);
    }

    void authorityTemplate(String host) {
        var client = new RestTemplate();
        client.getForObject("http://{host}/items", String.class, host);
    }

    void uri() {
        var client = new RestTemplate();
        client.getForObject(URI.create("http://stock.example.invalid/items"), String.class);
    }

    void repeated() {
        var client = new RestTemplate();
        client.getForObject("https://stock.example.invalid/items", String.class);
        client.getForObject("http://stock.example.invalid/items", String.class);
    }

    void field() {
        shared.getForObject("http://stock.example.invalid/items", String.class);
    }

    void injected(RestTemplate client) {
        client.getForObject("http://stock.example.invalid/items", String.class);
    }
}
