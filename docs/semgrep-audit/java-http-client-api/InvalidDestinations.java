package fixtures.invalid;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;

class InvalidDestinations {
    void malformed() throws Exception {
        var client = HttpClient.newHttpClient();
        client.send(HttpRequest.newBuilder(URI.create("http://stock.example.invalid/%GG")).build(), BodyHandlers.discarding());
        client.send(HttpRequest.newBuilder(URI.create("http:stock.example.invalid/items")).build(), BodyHandlers.discarding());
        client.send(HttpRequest.newBuilder(URI.create("http://stock.example.invalid:unknown/items")).build(), BodyHandlers.discarding());
    }
}
