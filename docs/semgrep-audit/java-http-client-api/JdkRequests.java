package fixtures.jdk;

import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;

class JdkRequests {
    void request(String endpoint) throws Exception {
        var client = HttpClient.newHttpClient();
        client.send(HttpRequest.newBuilder(URI.create("http://stock.example.invalid/items")).build(), BodyHandlers.discarding());
        client.send(HttpRequest.newBuilder(URI.create("https://stock.example.invalid/items")).build(), BodyHandlers.discarding());
        client.send(HttpRequest.newBuilder(URI.create(endpoint)).build(), BodyHandlers.discarding());
        client.send(HttpRequest.newBuilder(URI.create("http://localhost:8180/items")).build(), BodyHandlers.discarding());

        var abandoned = HttpRequest.newBuilder(URI.create("http://stock.example.invalid/unused")).build();
        var replaced = HttpRequest.newBuilder(URI.create("http://stock.example.invalid/items"))
            .uri(URI.create("https://stock.example.invalid/items")).build();
        client.send(replaced, BodyHandlers.discarding());

        var effective = HttpRequest.newBuilder(URI.create("https://stock.example.invalid/items"))
            .uri(URI.create("http://stock.example.invalid/items")).build();
        client.send(effective, BodyHandlers.discarding());

        var builder = HttpRequest.newBuilder(URI.create("https://stock.example.invalid/items"));
        builder.uri(URI.create("http://stock.example.invalid/items"));
        client.send(builder.build(), BodyHandlers.discarding());

        final String address = "http://stock.example.invalid/items";
        final String alias = address;
        client.send(HttpRequest.newBuilder(URI.create(alias)).build(), BodyHandlers.discarding());
    }

    int legacy(URL dynamic) throws Exception {
        URL endpoint = new URL("http://stock.example.invalid/items");
        HttpURLConnection connection = (HttpURLConnection) endpoint.openConnection();
        int status = connection.getResponseCode();
        connection.disconnect();

        URLConnection streamConnection = new URL("http://stock.example.invalid/items").openConnection();
        streamConnection.getInputStream().close();
        URI.create("http://stock.example.invalid/items").toURL().openStream().close();
        URI.create("https://stock.example.invalid/items").toURL().openStream().close();
        dynamic.openStream().close();
        var unused = new URL("http://stock.example.invalid/unused").openConnection();
        return status;
    }
}
