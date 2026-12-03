import com.mongodb.BasicDBObject;
import com.mongodb.BasicDBObjectBuilder;

class MongoWherePositive {
    BasicDBObject put(String input) {
        BasicDBObject query = new BasicDBObject();
        query.put("$where", "this.name == '" + input + "'");
        return query;
    }

    BasicDBObject append(String input) {
        BasicDBObject query = new BasicDBObject();
        query.append("$where", input);
        return query;
    }

    BasicDBObject constructor(String input) {
        return new BasicDBObject("$where", input);
    }

    BasicDBObject builderStart(String input) {
        return (BasicDBObject) BasicDBObjectBuilder.start("$where", input).get();
    }

    BasicDBObject builderChain(String input) {
        return (BasicDBObject) BasicDBObjectBuilder.start().add("$where", input).get();
    }

    BasicDBObject builderVariable(String input) {
        BasicDBObjectBuilder builder = BasicDBObjectBuilder.start();
        builder.add("$where", input);
        return (BasicDBObject) builder.get();
    }
}
