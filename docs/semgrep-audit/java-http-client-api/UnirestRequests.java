package fixtures.unirest;

import kong.unirest.core.Unirest;

class UnirestRequests {
    void load(String endpoint) {
        Unirest.get("http://stock.example.invalid/items").asString();
        Unirest.get("https://stock.example.invalid/items").asString();
        Unirest.get(endpoint).asString();
        Unirest.get("http://localhost:8180/items").asString();
        var built = Unirest.get("http://stock.example.invalid/unused");

        var configured = Unirest.get("http://stock.example.invalid/items").header("Accept", "application/json");
        configured.asString();
    }
}
