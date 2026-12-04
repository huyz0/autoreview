package fixtures.apache;

import java.net.URI;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.impl.client.HttpClients;

class ApacheRequests {
    void legacy(String endpoint) throws Exception {
        try (var client = HttpClients.createDefault()) {
            client.execute(new HttpGet("http://stock.example.invalid/items")).close();
            client.execute(new HttpGet("https://stock.example.invalid/items")).close();
            client.execute(new HttpGet(endpoint)).close();
            client.execute(new HttpGet("http://localhost:8180/items")).close();

            final String address = "http://stock.example.invalid/items";
            client.execute(new HttpGet(URI.create(address))).close();

            var replaced = new HttpGet("http://stock.example.invalid/items");
            replaced.setURI(URI.create("https://stock.example.invalid/items"));
            client.execute(replaced).close();

            var effective = new HttpGet("https://stock.example.invalid/items");
            effective.setURI(URI.create("http://stock.example.invalid/items"));
            client.execute(effective).close();
        }
    }

    void modern() throws Exception {
        try (var client = org.apache.hc.client5.http.impl.classic.HttpClients.createDefault()) {
            client.execute(
                new org.apache.hc.client5.http.classic.methods.HttpGet("http://stock.example.invalid/items"),
                response -> response.getCode());
            client.execute(
                new org.apache.hc.client5.http.classic.methods.HttpGet("https://stock.example.invalid/items"),
                response -> response.getCode());
        }
    }
}
