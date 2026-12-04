package fixtures.homonyms;

class LocalHomonyms {
    void noLibraryCalls(String endpoint) {
        new RestTemplate().getForObject("http://stock.example.invalid/items", String.class);
        Unirest.get("http://stock.example.invalid/items").asString();
        HttpClients.createDefault().execute(new HttpGet("http://stock.example.invalid/items"));
    }

    static final class RestTemplate {
        <T> T getForObject(String label, Class<T> type) { return null; }
    }

    static final class Unirest {
        static Unirest get(String label) { return new Unirest(); }
        String asString() { return ""; }
    }

    static final class HttpClients {
        static HttpClients createDefault() { return new HttpClients(); }
        void execute(HttpGet item) {}
    }

    record HttpGet(String label) {}
}
