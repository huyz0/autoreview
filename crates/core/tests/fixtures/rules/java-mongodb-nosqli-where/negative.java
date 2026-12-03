import com.mongodb.BasicDBObject;
import com.mongodb.BasicDBObjectBuilder;
import com.mongodb.client.model.Filters;

class MongoWhereNegative {
    BasicDBObject literalWhere(String input) {
        return new BasicDBObject("$where", "this.name == 'fixed'");
    }

    BasicDBObject ordinaryField(String input) {
        BasicDBObject query = new BasicDBObject();
        query.put("name", input);
        query.append("email", input);
        return query;
    }

    Object comparison(String input) {
        return Filters.eq("name", input);
    }

    FakeQuery fake(String input) {
        FakeQuery query = new FakeQuery();
        query.put("$where", input);
        return query;
    }

    static class FakeQuery {
        FakeQuery put(String key, String value) { return this; }
    }

    BasicDBObject constantVariable() {
        String predicate = "this.name == 'fixed'";
        return new BasicDBObject("$where", predicate);
    }

    BasicDBObject ordinaryBuilder(String input) {
        return (BasicDBObject) BasicDBObjectBuilder.start().add("name", input).get();
    }
}
